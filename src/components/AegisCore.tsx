// AEGIS-Kern — das HUD-Sinnbild der App: eine Stahl-Kugel mit rotierenden Meridianen,
// rotem Kern und Defense-Radar-Sweep. Reiner SVG + CSS (kein 3D-Paket), performant und
// respektiert `prefers-reduced-motion`. Das Gegenstück zu Jamess „Gehirn", aber als
// unsere Kugel: Souveränität + Schutz statt Consumer-Butler.

type CoreState = "ready" | "idle" | "airgap";

export function AegisCore({
  localReady,
  airGap,
  label,
}: {
  localReady?: boolean;
  airGap?: boolean;
  label?: string;
}) {
  const state: CoreState = airGap ? "airgap" : localReady ? "ready" : "idle";
  const caption =
    state === "airgap"
      ? "AIR-GAP · nur lokal"
      : state === "ready"
        ? "Lokaler Kern · bereit"
        : "Kern · Standby";

  // Gleichmäßig verteilte Skalenstriche am äußeren Radarring.
  const ticks = Array.from({ length: 48 }, (_, i) => i);

  return (
    <div
      className={`aegis-core aegis-${state}`}
      role="img"
      aria-label={label ?? `AEGIS-Kern: ${caption}`}
    >
      <svg viewBox="0 0 240 240" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
        <defs>
          <radialGradient id="aegisSphere" cx="38%" cy="32%" r="80%">
            <stop offset="0%" stopColor="#cfe0ea" />
            <stop offset="42%" stopColor="#7f98ab" />
            <stop offset="78%" stopColor="#36465a" />
            <stop offset="100%" stopColor="#1a2430" />
          </radialGradient>
          <radialGradient id="aegisCore" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#ffd7cf" />
            <stop offset="35%" stopColor="#ff5a46" />
            <stop offset="100%" stopColor="#8a1b12" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="aegisSweep" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#f6c500" stopOpacity="0" />
            <stop offset="100%" stopColor="#f6c500" stopOpacity="0.5" />
          </linearGradient>
          <linearGradient id="aegisSweepGreen" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#37c75a" stopOpacity="0" />
            <stop offset="100%" stopColor="#37c75a" stopOpacity="0.5" />
          </linearGradient>
          <filter id="aegisGlow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="3" result="b" />
            <feMerge>
              <feMergeNode in="b" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Äußerer Radar-Ring mit Skala */}
        <g className="aegis-grid">
          <circle cx="120" cy="120" r="112" />
          <circle cx="120" cy="120" r="96" />
          <g className="aegis-ticks">
            {ticks.map((i) => (
              <line
                key={i}
                x1="120"
                y1="10"
                x2="120"
                y2={i % 4 === 0 ? 20 : 16}
                transform={`rotate(${(360 / ticks.length) * i} 120 120)`}
              />
            ))}
          </g>
        </g>

        {/* Radar-Sweep */}
        <g className="aegis-radar">
          <path d="M120 120 L120 20 A100 100 0 0 1 206 70 Z" fill="url(#aegisSweep)" />
          <line x1="120" y1="120" x2="120" y2="18" />
        </g>

        {/* Die Kugel */}
        <g className="aegis-sphere" filter="url(#aegisGlow)">
          <circle cx="120" cy="120" r="64" fill="url(#aegisSphere)" />
          {/* Meridiane / Breitenkreise für die 3D-Anmutung */}
          <g className="aegis-meridians">
            <ellipse cx="120" cy="120" rx="64" ry="22" />
            <ellipse cx="120" cy="120" rx="64" ry="44" />
            <ellipse cx="120" cy="120" rx="22" ry="64" />
            <ellipse cx="120" cy="120" rx="44" ry="64" />
            <line x1="56" y1="120" x2="184" y2="120" />
          </g>
          {/* Roter Kern */}
          <circle className="aegis-heart" cx="120" cy="120" r="12" fill="url(#aegisCore)" />
          <circle className="aegis-heart-dot" cx="120" cy="120" r="4" />
        </g>

        {/* Umlaufender Knoten */}
        <g className="aegis-orbit">
          <circle cx="120" cy="40" r="3.4" />
        </g>
      </svg>
      <span className="aegis-caption">{caption}</span>
    </div>
  );
}
