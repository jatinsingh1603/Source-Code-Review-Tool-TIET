export type Person = { username: string; display_name?: string | null };

/** A user's display name for a username or id in the history ("admin" → "Administrator"). */
export function personName(who: string | null | undefined, users?: Person[] | null): string {
  if (!who) return "someone";
  const u = users?.find((x) => x.username === who);
  return u?.display_name || who;
}
