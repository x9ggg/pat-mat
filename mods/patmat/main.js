// pat&mat cards in the Herdr app: each agent's name, full name, role and doing, read from the
// patmat.* labels that `patmat card` writes on its terminal. Sub-agents sit under the agent that started them.

import { View, div } from "gpui-kit";
import { v_flex, h_flex } from "gpui-base";
import { agents, terminals, theme, run, props, closeOverlay } from "herdr";

// Labels never expire, so patmat stamps doing with the time it was set and drops it after this long.
const DOING_TTL_MS = 6 * 60 * 60 * 1000;
const SHELL_RE = /^(sh|bash|zsh|fish|dash|ash|ksh|mksh|csh|tcsh|nu|elvish|xonsh|pwsh)$/;
const isShell = (name) => SHELL_RE.test(String(name ?? "").trim().replace(/^.*\//, "").replace(/^-/, "").toLowerCase());
const KNOWN_AGENT_RE = /^(claude|claude-code|codex|gemini|grok|kimi|kimi-code|kimi-cli|kimi code|agy|antigravity|antigravity-cli|pi|cursor|devin|cline|omp|mastracode|opencode|copilot|kiro|droid|amp|hermes|kilo|qodercli|qwen|letta|maki|muse)$/;
const KIMI_NAME_RE = /^(kimi|kimi-code|kimi-cli|kimi code)$/;
const KIMI_TRUNCATED_RE = /^(kim|kimi c|kimi co|kimi cod|kimi-|kimi-c|kimi-co|kimi-cod|kimi-cl)$/;
const normProc = (name) => String(name ?? "").trim().replace(/^.*\//, "").replace(/^-/, "").toLowerCase();
const isKnownTerminalAgent = (k) => {
  const fg = normProc(k.foreground?.name);
  const prog = normProc(k.program?.name);
  if (fg) {
    if (isShell(fg)) return false;
    if (KNOWN_AGENT_RE.test(fg)) return true;
    return KIMI_TRUNCATED_RE.test(fg) && KIMI_NAME_RE.test(prog);
  }
  return Boolean(prog) && !isShell(prog) && KNOWN_AGENT_RE.test(prog);
};
const procName = (k) => normProc(k.foreground?.name) || normProc(k.program?.name);
const isListedTerminal = (k) => {
  if (k.state !== "live") return false;
  const p = procName(k);
  if (p && isShell(p)) return false;
  if (k.reported === true || (k.reported === undefined && Boolean(k.status))) return true;
  return Boolean(k.labels?.["patmat.name"]) && isKnownTerminalAgent(k);
};

export default class PatMat extends View {
  init(_props, cx) {
    // A doing goes stale by the clock, with no change in the data to redraw on.
    cx.timer.every(600000, (cx) => cx.notify());
  }

  render() {
    const t = theme();
    const now = Date.now();
    const paned = new Set(agents().map((a) => a.address));
    // The roster as `patmat who` lists it: live terminals that report a status, or carry a card while running a known agent (never a plain shell or generic wrapper like node).
    const roster = terminals().filter(isListedTerminal);
    const listed = new Set(roster.map((k) => k.address));

    const card = (k, depth) => {
      const l = k.labels ?? {};
      const full = l["patmat.name"] || k.name || k.address;
      const name = l["patmat.short"] || full;
      const doing = Number(l["patmat.doing_at"] ?? 0) + DOING_TTL_MS > now ? l["patmat.doing"] : null;
      const status = k.status === "error" ? "blocked" : k.status;
      return v_flex()
        .id(`card-${k.address}`)
        .ml(depth * 14)
        .px(8)
        .py(6)
        .gap(2)
        .flex_none()
        .rounded(8)
        .cursor_pointer()
        .hover((s) => s.bg(t.hover))
        // An agent with a pane is shown there; a sub-agent without one opens as a peek.
        .on_click(() => run(paned.has(k.address) ? "pane.focus" : "terminal.peek", { terminal: k.address }))
        .child(h_flex().gap(6).items_center()
          .child(div().size(7).flex_none().rounded(4).bg(t[status] ?? t.dim))
          .child(div().min_w(0).truncate().font_semibold().text_color(t.foreground).child(name))
          .child(div().flex_1().min_w(0).truncate().text_size(11).text_color(t.dim).child(name === full ? "" : full))
          .child(div().flex_none().text_size(11).text_color(t.dim).child(k.program?.name ?? "")))
        .when(Boolean(l["patmat.role"]), (el) => el.child(div().pl(13).truncate().text_size(12).text_color(t.muted).child(l["patmat.role"] ?? "")))
        .when(Boolean(doing), (el) => el.child(div().pl(13).truncate().text_size(12).text_color(t.dim).child(doing ?? "")));
    };
    const seen = new Set();
    const tree = (parent, depth) => roster
      .filter((k) => !seen.has(k.address) && (listed.has(k.parent) ? k.parent : null) === parent)
      .flatMap((k) => {
        seen.add(k.address);
        return [card(k, depth), ...tree(k.address, depth + 1)];
      });
    const rows = tree(null, 0);

    return v_flex()
      .size_full()
      .min_h(0)
      .bg(t.chrome)
      .text_size(13)
      .child(h_flex().px(16).h(36).flex_none().items_center().justify_between()
        .child(div().text_size(11.5).font_medium().text_color(t.dim).child("pat&mat"))
        // Shown as a window, it needs its own way to close.
        .when(Boolean(props()?.overlay), (el) => el.child(div()
          .id("close")
          .px(4)
          .rounded(4)
          .text_color(t.dim)
          .cursor_pointer()
          .hover((s) => s.bg(t.hover).text_color(t.foreground))
          .on_mouse_down("left", (_e, cx) => cx.stop_propagation())
          .on_click(() => {
            const overlay = props()?.overlay;
            if (overlay) closeOverlay(overlay);
          })
          .child("×"))))
      .when(rows.length === 0, (el) => el.child(div().px(16).text_size(12).text_color(t.dim).child("No agents yet. An agent appears here once it reports a status or posts a card with patmat card.")))
      .child(v_flex().id("cards").flex_1().min_h(0).px(8).pb(8).overflow_y_scrollbar().children(rows));
  }
}
