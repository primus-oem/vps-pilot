package secrets

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"github.com/primus-oem/vps-pilot/core/internal/state"
	sshtransport "github.com/primus-oem/vps-pilot/core/internal/transport/ssh"
)

type Broker interface {
	Provision(context.Context, state.Host, ProvisionRequest, []byte) (ProvisionReceipt, error)
	Revoke(context.Context, state.Host, ProvisionReceipt) error
}

type ProvisionRequest struct {
	Project     string
	Environment string
	Service     string
	Name        string
	Version     string
}

func (r ProvisionRequest) TargetPath() (string, error) {
	if err := r.validate(); err != nil {
		return "", err
	}
	return path.Join(SecretRoot, r.Project, r.Environment, r.Service, r.Name+"."+r.Version), nil
}

type ProvisionReceipt struct {
	TargetPath string `json:"target_path"`
	OwnerMode  string `json:"owner_mode"`
	Version    string `json:"version"`
	Digest     string `json:"digest"`
}

type SSHBroker struct {
	manager *sshtransport.Manager
}

var scopeSegmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`)
var versionSegmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

func NewSSHBroker(manager *sshtransport.Manager) *SSHBroker {
	return &SSHBroker{manager: manager}
}

func (b *SSHBroker) Provision(ctx context.Context, host state.Host, request ProvisionRequest, value []byte) (receipt ProvisionReceipt, err error) {
	defer clear(value)
	if b == nil || b.manager == nil {
		return receipt, errors.New("secret broker is not configured")
	}
	if err := request.validate(); err != nil {
		return receipt, err
	}
	if len(value) == 0 || len(value) > maxSecretSize {
		return receipt, errors.New("secret value must contain 1 MiB or less")
	}
	fs, closeFS, err := b.open(ctx, host, "provisioning")
	if err != nil {
		return receipt, err
	}
	defer closeFS()
	return provision(fs, request, value)
}

func (b *SSHBroker) Revoke(ctx context.Context, host state.Host, receipt ProvisionReceipt) error {
	if receipt.TargetPath == "" || !path.IsAbs(receipt.TargetPath) || !safeSecretPath(receipt.TargetPath) {
		return errors.New("invalid secret revoke target")
	}
	if b == nil || b.manager == nil {
		return errors.New("secret broker is not configured")
	}
	fs, closeFS, err := b.open(ctx, host, "revocation")
	if err != nil {
		return err
	}
	defer closeFS()
	return revoke(fs, receipt.TargetPath)
}

func (b *SSHBroker) open(ctx context.Context, host state.Host, purpose string) (remoteFS, func(), error) {
	timeout := contextTimeout(host)
	connectCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, err := b.manager.Connect(connectCtx, sshtransport.Config{
		Alias: host.SSHAlias, Host: host.Host, User: host.User, Port: host.Port,
		IdentityFiles: []string{host.IdentityFile}, KnownHostsFile: host.KnownHostsFile,
		Timeout: timeout,
	})
	if err != nil || client == nil {
		return nil, nil, fmt.Errorf("strict SSH connection for secret %s failed", purpose)
	}
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		return nil, nil, fmt.Errorf("open SFTP session for secret %s failed", purpose)
	}
	return sftpFS{client: sftpClient}, func() { _ = sftpClient.Close() }, nil
}

// SecretRoot is the only remote directory tree the broker writes to.
const SecretRoot = "/srv/vps-pilot/secrets"

const maxSecretSize = 1024 * 1024

// remoteFS is the minimal SFTP surface the broker needs. It lets the
// provisioning protocol be tested without a remote host.
type remoteFS interface {
	Lstat(string) (os.FileInfo, error)
	Mkdir(string) error
	Chmod(string, os.FileMode) error
	CreateExclusive(string) (remoteFile, error)
	Rename(string, string) error
	Remove(string) error
}

type remoteFile interface {
	io.Writer
	Chmod(os.FileMode) error
	Close() error
}

type sftpFS struct {
	client *sftp.Client
}

func (f sftpFS) Lstat(name string) (os.FileInfo, error)    { return f.client.Lstat(name) }
func (f sftpFS) Mkdir(name string) error                   { return f.client.Mkdir(name) }
func (f sftpFS) Chmod(name string, mode os.FileMode) error { return f.client.Chmod(name, mode) }
func (f sftpFS) Rename(oldName, newName string) error      { return f.client.Rename(oldName, newName) }
func (f sftpFS) Remove(name string) error                  { return f.client.Remove(name) }
func (f sftpFS) CreateExclusive(name string) (remoteFile, error) {
	return f.client.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
}

func provision(fs remoteFS, request ProvisionRequest, value []byte) (ProvisionReceipt, error) {
	target, err := request.TargetPath()
	if err != nil {
		return ProvisionReceipt{}, err
	}
	root := path.Dir(target)
	if err := ensurePrivateDirectoryTree(fs, root); err != nil {
		return ProvisionReceipt{}, err
	}
	if _, err := fs.Lstat(target); err == nil {
		return ProvisionReceipt{}, errors.New("secret version already exists; rotate to a new version")
	} else if !os.IsNotExist(err) {
		return ProvisionReceipt{}, errors.New("inspect existing secret version failed")
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		clear(random)
		return ProvisionReceipt{}, errors.New("generate secret staging name failed")
	}
	suffix := hex.EncodeToString(random)
	clear(random)
	temp := path.Join(root, ".secret-"+suffix)
	file, err := fs.CreateExclusive(temp)
	if err != nil {
		return ProvisionReceipt{}, errors.New("create secret staging file failed")
	}
	var closeOnce sync.Once
	closeFile := func() error {
		var closeErr error
		closeOnce.Do(func() { closeErr = file.Close() })
		return closeErr
	}
	if err := file.Chmod(0600); err != nil {
		_ = closeFile()
		_ = fs.Remove(temp)
		return ProvisionReceipt{}, errors.New("restrict secret staging file permissions failed")
	}
	written, err := file.Write(value)
	if err == nil && written != len(value) {
		err = errors.New("incomplete secret write")
	}
	if closeErr := closeFile(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = fs.Remove(temp)
		return ProvisionReceipt{}, errors.New("write secret staging file failed")
	}
	// SFTP rename does not replace an existing file, so a concurrent writer of
	// the same version cannot be silently overwritten.
	if err := fs.Rename(temp, target); err != nil {
		_ = fs.Remove(temp)
		return ProvisionReceipt{}, errors.New("activate secret file failed")
	}
	info, err := fs.Lstat(target)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return ProvisionReceipt{}, errors.New("verify secret target failed")
	}
	return ProvisionReceipt{
		TargetPath: target,
		OwnerMode:  "0600",
		Version:    request.Version,
		Digest:     ReferenceDigest(target),
	}, nil
}

func revoke(fs remoteFS, target string) error {
	info, err := fs.Lstat(target)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("secret revoke target is not a regular file")
	}
	if err := fs.Remove(target); err != nil {
		return errors.New("remove secret file failed")
	}
	return nil
}

// TargetPathFor returns the managed remote path of one secret version.
func TargetPathFor(application, environment, service, name, version string) (string, error) {
	return ProvisionRequest{
		Project: application, Environment: environment, Service: service, Name: name, Version: version,
	}.TargetPath()
}

// ReferenceDigest is the metadata-only identifier recorded for a secret file.
func ReferenceDigest(target string) string {
	return "sha256:" + hex.EncodeToString(pathDigest([]byte(target)))
}

// IsManagedSecretPath reports whether value is a canonical broker path.
func IsManagedSecretPath(value string) bool {
	return safeSecretPath(value)
}

func (r ProvisionRequest) validate() error {
	for _, value := range []string{r.Project, r.Environment, r.Service, r.Name} {
		if !scopeSegmentPattern.MatchString(value) {
			return errors.New("invalid secret provisioning scope")
		}
	}
	if !versionSegmentPattern.MatchString(r.Version) {
		return errors.New("invalid secret version")
	}
	return nil
}

func ensurePrivateDirectoryTree(client remoteFS, target string) error {
	current := "/"
	for _, segment := range strings.Split(strings.TrimPrefix(target, "/"), "/") {
		current = path.Join(current, segment)
		info, err := client.Lstat(current)
		if os.IsNotExist(err) {
			if err := client.Mkdir(current); err != nil {
				return errors.New("create secret directory failed")
			}
			if err := client.Chmod(current, 0700); err != nil {
				return errors.New("restrict secret directory permissions failed")
			}
			info, err = client.Lstat(current)
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("secret directory contains an invalid path component")
		}
		if current == "/srv/vps-pilot" || strings.HasPrefix(current, "/srv/vps-pilot/") {
			if info.Mode().Perm()&0077 != 0 {
				return errors.New("secret directory permissions are too broad")
			}
		}
	}
	return nil
}

func safeSecretPath(value string) bool {
	if path.Clean(value) != value {
		return false
	}
	segments := strings.Split(strings.TrimPrefix(value, "/"), "/")
	if len(segments) != 7 || segments[0] != "srv" || segments[1] != "vps-pilot" || segments[2] != "secrets" {
		return false
	}
	for _, segment := range segments[3:6] {
		if !scopeSegmentPattern.MatchString(segment) {
			return false
		}
	}
	separator := strings.IndexByte(segments[6], '.')
	if separator <= 0 || separator == len(segments[6])-1 {
		return false
	}
	return scopeSegmentPattern.MatchString(segments[6][:separator]) &&
		versionSegmentPattern.MatchString(segments[6][separator+1:])
}

func pathDigest(value []byte) []byte {
	sum := sha256.Sum256(value)
	return sum[:]
}

func contextTimeout(host state.Host) time.Duration {
	seconds := host.TimeoutSeconds
	if seconds <= 0 {
		seconds = 10
	}
	return time.Duration(seconds) * time.Second
}
