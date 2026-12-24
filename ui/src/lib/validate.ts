/** A git URL the server clones (https, one of its `hosts`, no credentials); null when valid. */
export function validateGitUrl(url: string, hosts: string[] = []): string | null {
  if (!url.trim()) return "Enter a repository URL.";
  if (/^git@/.test(url.trim())) return "The server clones over https. Use the repository's https:// URL.";
  try {
    const u = new URL(url.trim());
    if (u.protocol !== "https:") return "Use an https:// URL.";
    if (u.username || u.password) return "Do not put credentials in the URL. Upload an archive of a private repository instead.";
    if (hosts.length && !hosts.includes(u.hostname.toLowerCase())) return `The server clones from ${hosts.join(", ")} only.`;
    return null;
  } catch {
    if (/^[\w.-]+\.[a-z]{2,}\//i.test(url.trim())) return `Add https:// at the start, for example https://${url.trim()}`;
    return "This is not a valid URL.";
  }
}

/** A GitHub repository as `owner/name` or its https address; null when valid. */
export function validateGithubRepository(value: string): string | null {
  if (!value.trim()) return "Enter the repository as owner/name.";
  return /^(https:\/\/github\.com\/)?[A-Za-z0-9][A-Za-z0-9-]*\/[A-Za-z0-9_.-]+\/?$/.test(value.trim()) ? null : "Enter the repository as owner/name.";
}

/** Bytes as the megabytes an upload limit is given in. */
export function megabytes(bytes: number): string {
  const mb = bytes / (1024 * 1024);
  return `${mb >= 10 || Number.isInteger(mb) ? Math.floor(mb) : Math.floor(mb * 100) / 100} MB`;
}

/** Why a new password cannot be sent yet; the server checks its own rules again. */
export function newPasswordProblem(form: { current: string; next: string; again: string }): string | null {
  if (!form.current) return "Enter your current password.";
  if (form.next.length < 10) return "The new password needs at least 10 characters.";
  if (form.next !== form.again) return "The two new passwords are not the same.";
  if (form.next === form.current) return "Choose a password that differs from the current one.";
  return null;
}

/** The last path segment of a folder, repository URL or archive, as a project name. */
export function suggestName(type: string, path: string, url: string, file: File | null): string {
  if (type === "sample") return "KavachBank sample";
  const raw = type === "path" ? path : type === "git" || type === "github" ? url : type === "upload" ? file?.name ?? "" : "";
  const last = raw.trim().replace(/[\\/]+$/, "").split(/[\\/:]/).pop() ?? "";
  return last.replace(/\.(git|zip|tar\.gz|tgz|tar)$/i, "");
}
