// The timeline groups rows by path. Never use a row's first digest to
// represent an event that happens to share its path.
export function sha256(value) {
  return typeof value === "string" && /^[0-9a-f]{64}$/i.test(value) ? value.toLowerCase() : null;
}

export function targetDigest(ev) {
  if (!ev) return null;
  const image = ev.event_type === "process_create";
  const path = image ? ev.image : ev.file;
  const imageHash = image && ev.e3_doc?.raw?.process_image_hashes?.sha256;
  const primary = Array.isArray(ev.file_artefacts) ? ev.file_artefacts : [];
  const secondary = ev.e3_doc?.artefacts?.file;
  const files = [...primary, ...(Array.isArray(secondary) ? secondary : [])];
  // file_sha256 is the first artefact, not necessarily the executable
  // or even the current target. Use an explicit path match when possible.
  const matches = files.filter(f => path && f?.path === path);
  const values = matches.map(f => f.sha256).filter(Boolean);
  if (imageHash) values.push(imageHash);
  if (!files.length && !image && ev.file_sha256) values.push(ev.file_sha256);
  if (!image && !matches.length && primary.length === 1 && !primary[0]?.path) {
    values.push(primary[0]?.sha256);
  }
  const unique = new Set(values.map(sha256));
  return unique.size === 1 ? [...unique][0] : null;
}

export function eventDigest(it) {
  return it?.ev?.event_type === "process_create" || ["create", "modify", "delete", "move"].includes(it?.kind?.glyph)
    ? targetDigest(it.ev) : null;
}
