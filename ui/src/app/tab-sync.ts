/**
 * Keep this browser's open dashboard tabs in step when somebody signs in or out.
 *
 * The session is a cookie, which every tab shares, so a new tab is signed in already. What the
 * other tabs cannot see is that it changed: they are told over a same-origin BroadcastChannel.
 * No message carries anything of the session itself.
 */
export type TabMessage = { type: "signed-in" } | { type: "signed-out" };

const CHANNEL = "codekavach-session";

export function openTabChannel(onMessage: (m: TabMessage) => void): { post: (m: TabMessage) => void; close: () => void } {
  let channel: BroadcastChannel | null = null;
  try {
    channel = typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel(CHANNEL);
  } catch {
    channel = null;
  }
  if (channel) {
    channel.onmessage = (e: MessageEvent) => {
      const m = e.data as TabMessage | null;
      if (m && typeof m === "object" && typeof m.type === "string") onMessage(m);
    };
  }
  return {
    post: (m) => {
      try {
        channel?.postMessage(m);
      } catch {
        /* channel closed */
      }
    },
    close: () => channel?.close(),
  };
}

/**
 * Why the sign-in page is showing: another tab signed out, or the server ended the session
 * (expired or revoked). Router state cannot carry this: the auth guard redirects first.
 */
export const signOutNotice = { elsewhere: false, expired: false };
