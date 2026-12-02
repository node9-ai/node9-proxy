// Grok Build (formerly Cursor) hook payloads, in the shape the desktop app
// sends them. Copied field for field from payloads captured on Grok Build
// 3.32.24 (Linux, 2026-12-01) by a capture-only hook; the user's address,
// paths and ids are replaced. The same shapes reach node9 through its native
// ~/.cursor/hooks.json entries and through the Claude Code hooks the app
// imports from ~/.claude/settings.json.

export const CURSOR_WORKSPACE = '/home/dev/grok-test';

const common = {
  conversation_id: '1513ca75-0000-4224-bee8-3f484091f2a8',
  generation_id: '4e92d339-0000-4f07-b724-e689d38facb8',
  model: 'grok-4.7',
  session_id: '1513ca75-0000-4224-bee8-3f484091f2a8',
  cursor_version: '3.32.24',
  workspace_roots: [CURSOR_WORKSPACE],
  user_email: 'dev@example.test',
  transcript_path: '/home/dev/.cursor/projects/home-dev-grok-test/agent-transcripts/t.jsonl',
};

export function cursorPreToolShell(command: string): Record<string, unknown> {
  return {
    ...common,
    tool_name: 'Shell',
    tool_input: { command, cwd: '', timeout: 30000 },
    tool_use_id: '85e7ac92-0000-46d1-8b75-6988729f45b5',
    cwd: '',
    hook_event_name: 'preToolUse',
  };
}

export function cursorPreToolRead(filePath: string): Record<string, unknown> {
  return {
    ...common,
    tool_name: 'Read',
    tool_input: { file_path: filePath },
    // The app's call ids for file tools carry a newline.
    tool_use_id:
      'call-963c5531-0000-44e7-a771-27620b79d2d9-1\nfc_e2bd1159-0000-4a0e-b802-086bed274647_0',
    hook_event_name: 'preToolUse',
  };
}

export function cursorPreToolWrite(filePath: string, content: string): Record<string, unknown> {
  return {
    ...common,
    tool_name: 'Write',
    tool_input: { file_path: filePath, content },
    tool_use_id: 'call-c6a6f005-0000-4dbc-2\nfc_5ae47c63-0000-49c2_0',
    hook_event_name: 'preToolUse',
  };
}

export function cursorPrompt(prompt: string): Record<string, unknown> {
  return {
    ...common,
    model: 'grok-4.7-medium',
    model_id: 'grok-4.7',
    composer_mode: 'agent',
    prompt,
    attachments: [],
    hook_event_name: 'beforeSubmitPrompt',
  };
}

export function cursorPostToolShell(command: string, output: string): Record<string, unknown> {
  return {
    ...common,
    tool_name: 'Shell',
    tool_input: { command, cwd: '', timeout: 30000 },
    tool_output: JSON.stringify({ output, exitCode: 0 }),
    duration: 12.5,
    tool_use_id: '85e7ac92-0000-46d1-8b75-6988729f45b5',
    cwd: '',
    hook_event_name: 'postToolUse',
  };
}

export function cursorBeforeShell(command: string): Record<string, unknown> {
  return {
    ...common,
    command,
    cwd: '',
    sandbox: true,
    tool_use_id: '85e7ac92-0000-46d1-8b75-6988729f45b5',
    hook_event_name: 'beforeShellExecution',
  };
}

export function cursorBeforeRead(filePath: string, content: string): Record<string, unknown> {
  return {
    ...common,
    content,
    file_path: filePath,
    attachments: [],
    tool_use_id: 'call-963c5531-0000-44e7-a771-27620b79d2d9-1\nfc_e2bd1159-0000_0',
    hook_event_name: 'beforeReadFile',
  };
}

export const cursorStop: Record<string, unknown> = {
  ...common,
  model: 'grok-4.7-medium',
  status: 'completed',
  loop_count: 0,
  input_tokens: 28975,
  output_tokens: 315,
  cache_read_tokens: 20992,
  cache_write_tokens: 0,
  hook_event_name: 'stop',
};

export const cursorSessionStart: Record<string, unknown> = {
  ...common,
  generation_id: '',
  is_background_agent: false,
  composer_mode: 'agent',
  hook_event_name: 'sessionStart',
};
