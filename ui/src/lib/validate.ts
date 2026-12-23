/** A git URL the server can clone, without embedded credentials; null when valid. */
export function validateGitUrl(url: string): string | null {
  if (!url.trim()) return "Enter a repository URL.";
  if (/^git@[\w.-]+:[\w./-]+(\.git)?$/.test(url.trim())) return null;
  try {
    const u = new URL(url.trim());
    if (u.protocol !== "https:" && u.protocol !== "http:") return "Use an https:// or git@ URL.";
    if (u.username || u.password) return "Do not put credentials in the URL; configure a token on the server.";
    return null;
  } catch {
    if (/^[\w.-]+\.[a-z]{2,}\//i.test(url.trim())) return `Add https:// at the start, for example https://${url.trim()}`;
    return "This is not a valid URL.";
  }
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
  const raw = type === "path" ? path : type === "git" ? url : type === "upload" ? file?.name ?? "" : "";
  const last = raw.trim().replace(/[\\/]+$/, "").split(/[\\/:]/).pop() ?? "";
  return last.replace(/\.(git|zip|tar\.gz|tgz|tar)$/i, "");
}
