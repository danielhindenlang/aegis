export type ProviderCapability = 'chat' | 'vision' | 'image' | 'video' | '3d' | 'code' | 'documents';

export interface ProviderInfo {
  id: string;
  name: string;
  cloud: boolean;
  proOnly: boolean;
  capabilities: readonly ProviderCapability[];
}

export interface GenerationRequest {
  prompt: string;
  capability: ProviderCapability;
  files?: string[];
  model?: string;
}

export interface GenerationResult {
  provider: string;
  text?: string;
  assets?: string[];
  usage?: { input?: number; output?: number; estimatedCost?: number };
}

export interface AIProvider {
  info: ProviderInfo;
  isConfigured(): Promise<boolean>;
  generate(request: GenerationRequest): Promise<GenerationResult>;
}
