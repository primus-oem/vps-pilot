import { execFile } from 'node:child_process';
import { clean } from './coreProtocol';

export interface CoreResult {
  ok: boolean;
  stdout: string;
  stderr: string;
}

/**
 * Runs the local core with an argument vector (never through a shell) and
 * resolves with its output even when it exits non-zero, because commands such
 * as `app deploy` print a structured result before reporting failure.
 */
export function execCore(binary: string, args: string[], timeoutMs: number): Promise<CoreResult> {
  return new Promise((resolve) => {
    execFile(binary, args, {
      encoding: 'utf8', timeout: timeoutMs, maxBuffer: 2 * 1024 * 1024, windowsHide: true,
    }, (error, stdout, stderr) => {
      resolve({
        ok: !error,
        stdout: stdout ?? '',
        stderr: clean((stderr ?? '').trim() || (error ? error.message : '')),
      });
    });
  });
}

export async function runCore(binary: string, args: string[], timeoutMs: number): Promise<string> {
  const result = await execCore(binary, args, timeoutMs);
  if (!result.ok) {
    throw new Error(result.stderr || `vps-pilot ${args.slice(0, 2).join(' ')} failed`);
  }
  return result.stdout;
}
