import type { ProviderInfo } from './types';

export const providerCatalog: ProviderInfo[] = [
  { id: 'local', name: 'Local AI', cloud: false, proOnly: false, capabilities: ['chat','code','documents'] },
  { id: 'openai', name: 'OpenAI', cloud: true, proOnly: true, capabilities: ['chat','vision','image','code','documents'] },
  { id: 'anthropic', name: 'Claude', cloud: true, proOnly: true, capabilities: ['chat','vision','code','documents'] },
  { id: 'google', name: 'Gemini', cloud: true, proOnly: true, capabilities: ['chat','vision','image','code','documents'] },
  { id: 'meshy', name: 'Meshy', cloud: true, proOnly: true, capabilities: ['3d'] }
];
