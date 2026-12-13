import { randomBytes } from 'node:crypto';
import * as vscode from 'vscode';

/** Webview options that only allow loading the extension's own media folder. */
export function webviewOptions(extensionUri: vscode.Uri): vscode.WebviewPanelOptions & vscode.WebviewOptions {
  return {
    enableScripts: true,
    retainContextWhenHidden: true,
    localResourceRoots: [vscode.Uri.joinPath(extensionUri, 'media')],
  };
}

/**
 * Builds a webview document with a strict CSP: no inline script or style,
 * scripts only with a per-render nonce, styles only from the media folder.
 * Every page renders its DOM with createElement/textContent in the scripts.
 */
export function webviewHtml(webview: vscode.Webview, extensionUri: vscode.Uri, title: string, script: string): string {
  const nonce = randomBytes(18).toString('base64');
  const media = (file: string): string => webview.asWebviewUri(vscode.Uri.joinPath(extensionUri, 'media', file)).toString();
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${webview.cspSource}; script-src 'nonce-${nonce}';">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="${media('webview.css')}">
<title>${title.replace(/[<>&"]/g, '')}</title>
</head>
<body>
<div id="app"></div>
<script nonce="${nonce}" src="${media('common.js')}"></script>
<script nonce="${nonce}" src="${media(script)}"></script>
</body>
</html>`;
}
