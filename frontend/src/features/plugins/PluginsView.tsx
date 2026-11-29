import { useEffect, useState } from "react";
import { api, APIError } from "../../api/client";
import type { User } from "../../api/types";
import { DeclarativeRenderer, type DeclarativeBlock } from "../../plugin-bridge/DeclarativeRenderer";
import { SandboxedIframeHost } from "../../plugin-bridge/SandboxedIframeHost";

export interface MountedPlugin {
  id: string;
  name: string;
  version: string;
  tier: string;
  permissions: {
    secrets: string[];
    network_egress: string[];
    workspace_fs: string;
    external_control: string;
    ui_widget: string;
    routes: string[];
  };
  ui_slots: Array<{ slot_id: string; mode: string; config: Record<string, unknown> }>;
}

export interface StagedPlugin {
  plugin_id: string;
  rev: string;
  status: string;
  tree_digest: string | null;
  tier: string | null;
  name: string;
  version: string | null;
  permissions: MountedPlugin["permissions"] | null;
  sandbox_report: {
    passed: boolean;
    duration_ms: number;
    tools_registered: string[];
    errors: string[];
  } | null;
  auto_approve_eligible: boolean;
  escalation_reasons: string[];
}

interface PluginsViewProps {
  user: User;
}

export function PluginsView({ user }: PluginsViewProps) {
  const [plugins, setPlugins] = useState<MountedPlugin[]>([]);
  const [staged, setStaged] = useState<StagedPlugin[]>([]);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setError(null);
    try {
      const { plugins: p } = await api.listPlugins();
      setPlugins(p);
      if (user.role === "owner") {
        const { staged: s } = await api.listStagedPlugins();
        setStaged(s);
      }
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Failed to load plugins");
    }
  }

  useEffect(() => {
    void refresh();
  }, [user.role]);

  return (
    <div className="space-y-6 p-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Plugins & Creator Mode Staging</h2>
        <p className="text-xs text-slate-400">
          Community and Creator-Mode plugins run strictly in out-of-process isolated hosts with explicit capability manifests.
        </p>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      <section className="space-y-3">
        <h3 className="text-sm font-semibold text-slate-200">Installed Plugins ({plugins.length})</h3>
        {plugins.map((p) => (
          <div key={p.id} className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-medium text-slate-100">{p.name}</span>
                <span className="font-mono text-xs text-slate-400">
                  {p.id}@{p.version}
                </span>
                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[11px] text-emerald-300">
                  tier:{p.tier}
                </span>
              </div>
              {user.role === "owner" && (
                <button
                  type="button"
                  onClick={() => void api.removePlugin(p.id).then(refresh).catch((e) => setError(e.message))}
                  className="rounded border border-rose-500/30 px-2.5 py-1 text-xs text-rose-300 hover:bg-rose-500/10"
                >
                  Unload
                </button>
              )}
            </div>

            <div className="flex flex-wrap gap-1.5 font-mono text-[11px] text-slate-300">
              <span className="rounded bg-slate-800 px-2 py-0.5">fs:{p.permissions.workspace_fs}</span>
              <span className="rounded bg-slate-800 px-2 py-0.5">broker:{p.permissions.external_control}</span>
              <span className="rounded bg-slate-800 px-2 py-0.5">ui:{p.permissions.ui_widget}</span>
              <span className="rounded bg-slate-800 px-2 py-0.5">
                egress:{p.permissions.network_egress.join(",") || "none"}
              </span>
              {p.permissions.secrets.length > 0 && (
                <span className="rounded bg-amber-500/20 px-2 py-0.5 text-amber-200">
                  secrets:{p.permissions.secrets.join(",")}
                </span>
              )}
            </div>

            {p.ui_slots.map((slot) => (
              <div key={slot.slot_id} className="pt-2">
                {slot.mode === "declarative" && Array.isArray(slot.config.blocks) ? (
                  <DeclarativeRenderer
                    blocks={slot.config.blocks as DeclarativeBlock[]}
                    onAction={(action, params) => void api.invokePluginRpc(p.id, action, params)}
                  />
                ) : slot.mode === "sandboxed_iframe" && typeof slot.config.html === "string" ? (
                  <SandboxedIframeHost
                    pluginId={p.id}
                    title={`${p.name} — ${slot.slot_id}`}
                    htmlBody={slot.config.html}
                  />
                ) : null}
              </div>
            ))}
          </div>
        ))}
        {plugins.length === 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
            No isolated plugins mounted yet.
          </div>
        )}
      </section>

      {user.role === "owner" && (
        <section className="space-y-3">
          <h3 className="text-sm font-semibold text-slate-200">Creator Mode Staging Review ({staged.length})</h3>
          {staged.map((item) => (
            <div
              key={`${item.plugin_id}@${item.rev}`}
              className="space-y-2 rounded-xl border border-amber-500/30 bg-slate-900/70 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-mono text-sm text-amber-200">
                    {item.plugin_id}@{item.rev}
                  </span>
                  <span className="ml-2 rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] uppercase text-slate-300">
                    {item.status}
                  </span>
                </div>
                {item.status === "pending_approval" && (
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        void api.approveStagedPlugin(item.plugin_id, item.rev).then(refresh).catch((e) => setError(e.message))
                      }
                      className="rounded-lg bg-emerald-500 px-3 py-1 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                    >
                      Approve & Promote
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void api.rejectStagedPlugin(item.plugin_id, item.rev).then(refresh).catch((e) => setError(e.message))
                      }
                      className="rounded-lg border border-rose-500/40 px-3 py-1 text-xs text-rose-300 hover:bg-rose-500/10"
                    >
                      Reject
                    </button>
                  </div>
                )}
              </div>
              {item.sandbox_report && (
                <div className="font-mono text-xs text-slate-300">
                  Sandbox: {item.sandbox_report.passed ? "PASSED" : "FAILED"} ({item.sandbox_report.duration_ms} ms) · tools:{" "}
                  {item.sandbox_report.tools_registered.join(", ") || "none"}
                </div>
              )}
              {item.escalation_reasons.length > 0 && (
                <div className="text-xs text-amber-300">
                  Manual Owner review required: {item.escalation_reasons.join(" · ")}
                </div>
              )}
            </div>
          ))}
          {staged.length === 0 && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
              No staged Creator-Mode plugins awaiting review.
            </div>
          )}
        </section>
      )}
    </div>
  );
}
