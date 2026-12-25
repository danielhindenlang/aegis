import { providerCatalog } from './providers/catalog';
import type { ProviderCapability, ProviderInfo } from './providers/types';
import type { Plan } from './license';
export type PrivacyMode='local'|'hybrid'|'cloud';
export function route(capability:ProviderCapability, plan:Plan, privacy:PrivacyMode='hybrid'):ProviderInfo[] {
 return providerCatalog.filter(p=>p.capabilities.includes(capability)).filter(p=>privacy!=='local'||!p.cloud).filter(p=>!p.proOnly||plan!=='free').sort((a,b)=>Number(a.cloud)-Number(b.cloud));
}
