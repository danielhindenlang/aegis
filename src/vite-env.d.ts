// Typen fuer die zur Bauzeit ersetzten Vite-Umgebungsvariablen (import.meta.env).
// Selbsttragend gehalten, damit die Typpruefung nicht von der Aufloesung von "vite/client" abhaengt.
interface ImportMetaEnv {
  /** AEGIS-Edition, siehe src/core/edition.ts. Ungesetzt ⇒ voller Build. */
  readonly VITE_AEGIS_EDITION?: string;
  readonly [key: string]: string | boolean | undefined;
}
interface ImportMeta {
  readonly env: ImportMetaEnv;
}
