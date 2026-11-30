// src/addons/ai-tools-catalog.ts
// The AI tools the inventory can recognise on a machine (ai-tools.ts), and
// the marks that prove each is installed. A tool that is not here is not
// reported, with one exception: a browser extension that asks for access to
// one of AI_CHAT_HOSTS.
//
// Rules for an entry:
//  - Never an agent node9 hooks (agent-ids.ts): those have their own rows.
//  - Every identifier comes from the vendor's store page, docs or package,
//    never from memory. A missing mark only means "not found"; a wrong one
//    names the wrong tool.
//  - `id` is what the dashboard files the row and its first sighting under:
//    never change one that shipped.

export type ToolKind = 'app' | 'models' | 'agent' | 'extension';

export interface CatalogTool {
  id: string;
  name: string;
  vendor?: string;
  /** app: a chat app. models: runs models on the machine. agent: a coding
   *  agent node9 has no hook for. extension: a browser extension. */
  kind: ToolKind;
  /** macOS bundle names in /Applications or ~/Applications. */
  macApps?: string[];
  /** Windows Store package family prefixes (up to and including the `_`),
   *  matched against the folders of %LOCALAPPDATA%\Packages. */
  winPackages?: string[];
  /** Folder names under %LOCALAPPDATA%\Programs or %ProgramFiles%. */
  winDirs?: string[];
  /** Linux launcher names without `.desktop` (a flatpak id is one). */
  desktopFiles?: string[];
  /** Command names on PATH. */
  bins?: string[];
  /** VS Code family extension ids, `publisher.name`, lowercase. */
  editorExtensions?: string[];
  /** Chrome Web Store ids (also what Edge, Brave and Arc use for them). */
  chromeExtensions?: string[];
  /** Firefox add-on ids. */
  firefoxExtensions?: string[];
  /** Which reader lists the models this tool keeps on disk. */
  models?: 'ollama' | 'lmstudio' | 'gpt4all';
}

/**
 * AI chat sites. An extension outside the catalog whose manifest asks for
 * access to one of them can read what a person writes there, so it is
 * reported. A pattern wider than the site (`<all_urls>`) does not count.
 */
export const AI_CHAT_HOSTS: readonly string[] = [
  'aistudio.google.com',
  'chat.deepseek.com',
  'chat.mistral.ai',
  'chat.openai.com',
  'chatgpt.com',
  'claude.ai',
  'copilot.microsoft.com',
  'gemini.google.com',
  'grok.com',
  'meta.ai',
  'notebooklm.google.com',
  'perplexity.ai',
  'poe.com',
];

/**
 * Checked 2026-11-30 against the Chrome Web Store, the VS Code Marketplace
 * gallery API, Flathub, the Snap Store, npm, PyPI and the vendors' docs.
 * Left out because no public source confirmed them: Perplexity's extension,
 * the Copilot and Perplexity desktop apps, most macOS bundle names, Msty,
 * AnythingLLM, Kiro, Trae, Goose's command, the Amazon Q CLI's command.
 * `amp` is left out on purpose: the name is shared by an older text editor.
 * The ChatGPT Windows app is left out: its Store package is named
 * OpenAI.Codex and installs codex.exe, so it cannot be told apart from the
 * Codex app, an agent node9 hooks.
 */
export const AI_TOOLS: CatalogTool[] = [
  // Chat apps.
  {
    id: 'cherry-studio',
    name: 'Cherry Studio',
    vendor: 'CherryHQ',
    kind: 'app',
    desktopFiles: ['com.cherry_ai.CherryStudio'],
  },
  {
    id: 'llm-cli',
    name: 'LLM (command line)',
    vendor: 'Simon Willison',
    kind: 'app',
    bins: ['llm'],
  },

  // Models on the machine.
  {
    id: 'ollama',
    name: 'Ollama',
    vendor: 'Ollama',
    kind: 'models',
    macApps: ['Ollama.app'],
    winDirs: ['Ollama'],
    bins: ['ollama'],
    models: 'ollama',
  },
  {
    id: 'lm-studio',
    name: 'LM Studio',
    vendor: 'Element Labs',
    kind: 'models',
    desktopFiles: ['ai.lmstudio.lm-studio'],
    bins: ['lms'],
    models: 'lmstudio',
  },
  {
    id: 'jan',
    name: 'Jan',
    vendor: 'Menlo Research',
    kind: 'models',
    desktopFiles: ['ai.jan.Jan', 'jan-ai'],
  },
  {
    id: 'gpt4all',
    name: 'GPT4All',
    vendor: 'Nomic',
    kind: 'models',
    desktopFiles: ['io.gpt4all.gpt4all'],
    models: 'gpt4all',
  },

  // Coding agents node9 has no hook for: editor extensions.
  {
    id: 'cline',
    name: 'Cline',
    vendor: 'Cline',
    kind: 'agent',
    editorExtensions: ['saoudrizwan.claude-dev'],
  },
  {
    id: 'roo-code',
    name: 'Roo Code',
    vendor: 'Roo Code',
    kind: 'agent',
    editorExtensions: ['rooveterinaryinc.roo-cline'],
  },
  {
    id: 'kilo-code',
    name: 'Kilo Code',
    vendor: 'Kilo Code',
    kind: 'agent',
    editorExtensions: ['kilocode.kilo-code'],
  },
  {
    id: 'continue',
    name: 'Continue',
    vendor: 'Continue',
    kind: 'agent',
    editorExtensions: ['continue.continue'],
  },
  {
    id: 'cody',
    name: 'Cody',
    vendor: 'Sourcegraph',
    kind: 'agent',
    editorExtensions: ['sourcegraph.cody-ai'],
  },
  {
    id: 'amazon-q',
    name: 'Amazon Q',
    vendor: 'Amazon Web Services',
    kind: 'agent',
    editorExtensions: ['amazonwebservices.amazon-q-vscode'],
  },
  {
    id: 'augment',
    name: 'Augment',
    vendor: 'Augment Computing',
    kind: 'agent',
    editorExtensions: ['augment.vscode-augment'],
  },
  {
    id: 'tabnine',
    name: 'Tabnine',
    vendor: 'Tabnine',
    kind: 'agent',
    editorExtensions: ['tabnine.tabnine-vscode', 'tabnine.tabnine-vscode-self-hosted-updater'],
  },
  {
    id: 'gemini-code-assist',
    name: 'Gemini Code Assist',
    vendor: 'Google',
    kind: 'agent',
    editorExtensions: ['google.geminicodeassist'],
  },
  { id: 'qodo', name: 'Qodo', vendor: 'Qodo', kind: 'agent', editorExtensions: ['codium.codium'] },
  {
    id: 'blackbox',
    name: 'Blackbox AI',
    vendor: 'BLACKBOXAI',
    kind: 'agent',
    editorExtensions: ['blackboxapp.blackbox', 'blackboxapp.blackboxagent'],
  },
  {
    id: 'supermaven',
    name: 'Supermaven',
    vendor: 'Supermaven',
    kind: 'agent',
    editorExtensions: ['supermaven.supermaven'],
  },
  {
    id: 'zencoder',
    name: 'Zencoder',
    vendor: 'Zencoder',
    kind: 'agent',
    editorExtensions: ['zencoderai.zencoder'],
  },

  // Coding agents node9 has no hook for: command line.
  { id: 'aider', name: 'Aider', vendor: 'Aider', kind: 'agent', bins: ['aider'] },
  { id: 'crush', name: 'Crush', vendor: 'Charm', kind: 'agent', bins: ['crush'] },
  { id: 'qwen-code', name: 'Qwen Code', vendor: 'Qwen', kind: 'agent', bins: ['qwen'] },
  { id: 'factory-droid', name: 'Droid', vendor: 'Factory', kind: 'agent', bins: ['droid'] },

  // Browser extensions (Chrome Web Store ids).
  {
    id: 'claude-extension',
    name: 'Claude in Chrome',
    vendor: 'Anthropic',
    kind: 'extension',
    chromeExtensions: ['fcoeoabgfenejglbffodgkkbkcdhcgfn'],
  },
  {
    id: 'chatgpt-extension',
    name: 'ChatGPT extension',
    vendor: 'OpenAI',
    kind: 'extension',
    chromeExtensions: ['hehggadaopoacecdllhhajmbjkdcmajg'],
  },
  {
    id: 'monica',
    name: 'Monica',
    vendor: 'Butterfly Effect',
    kind: 'extension',
    chromeExtensions: ['ofpnmcalabcbjgholdjcjblkibolbppb'],
  },
  {
    id: 'sider',
    name: 'Sider',
    kind: 'extension',
    chromeExtensions: ['difoiogjjojoaoomphldepapgpbgkhkb'],
  },
  {
    id: 'merlin',
    name: 'Merlin',
    kind: 'extension',
    chromeExtensions: ['camppjleccjaphfdbohjdohecfnoikec'],
  },
  {
    id: 'maxai',
    name: 'MaxAI',
    kind: 'extension',
    chromeExtensions: ['mhnlakgilnojmhinhkckjpncpbhabphi'],
  },
  {
    id: 'harpa-ai',
    name: 'HARPA AI',
    kind: 'extension',
    chromeExtensions: ['eanggfilgoajaocelnaflolkadkeghjp'],
  },
];
