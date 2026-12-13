package mcpserver

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/primus-oem/vps-pilot/core/internal/state"
)

func TestStdioServerExposesPolicyCapabilities(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "vps-pilot-test", Version: "test"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: isolatedCore(t)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "get_policy_capabilities", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatal("capabilities tool returned an error")
	}
	content, ok := result.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("expected structured content, got %T", result.StructuredContent)
	}
	if content["status"] != "ok" || content["mutations_enabled"] != true {
		t.Fatalf("unexpected capabilities response: %#v", content)
	}
	capabilities, ok := content["capabilities"].([]any)
	if !ok || len(capabilities) != 6 {
		t.Fatalf("unexpected capability list: %#v", content["capabilities"])
	}
}

func TestStdioServerExposesDeploymentToolsWithoutExecutingUnknownPlans(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "vps-pilot-test", Version: "test"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: isolatedCore(t)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	for _, name := range []string{"preflight_application_release", "execute_approved_plan", "reconcile_application_release", "release_status"} {
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{"digest": "unknown"}})
		if err != nil {
			t.Fatal(err)
		}
		content, ok := result.StructuredContent.(map[string]any)
		if !ok || content["status"] != "error" {
			t.Fatalf("unexpected %s response: %#v", name, result.StructuredContent)
		}
	}
}

func TestStdioServerListsHostsAndApplicationsSafely(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "vps-pilot-test", Version: "test"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: isolatedCore(t)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	for _, name := range []string{"hosts_list", "apps_list"} {
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
		if err != nil {
			t.Fatal(err)
		}
		if result.IsError {
			t.Fatalf("%s returned an error", name)
		}
		content, ok := result.StructuredContent.(map[string]any)
		if !ok || content["status"] != "ok" {
			t.Fatalf("unexpected %s response: %#v", name, result.StructuredContent)
		}
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "app_inventory", Arguments: map[string]any{"id": "missing"}})
	if err != nil {
		t.Fatal(err)
	}
	content, ok := result.StructuredContent.(map[string]any)
	if !ok || content["status"] != "error" {
		t.Fatalf("unexpected app_inventory response: %#v", result.StructuredContent)
	}
}

// isolatedCore starts the MCP server with a private, temporary state
// directory so tests never read or write the user's real state database.
func isolatedCore(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("go", "run", "../../cmd/vps-pilot", "mcp")
	cmd.Env = append(os.Environ(), state.StateDirEnv+"="+filepath.Join(t.TempDir(), "state"))
	return cmd
}
