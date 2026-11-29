import { useCallback, useEffect, useState } from "react";
import { api } from "./api/client";
import type { Tier2ApprovalChallenge, User, Workspace } from "./api/types";
import { LoginView } from "./features/auth/LoginView";
import { ChatRoomView } from "./features/chat/ChatRoomView";
import { FilesView } from "./features/files/FilesView";
import { PluginsView } from "./features/plugins/PluginsView";
import { ProvidersView } from "./features/providers/ProvidersView";
import { UsageAuditView } from "./features/usage/UsageAuditView";
import { VPSControlView } from "./features/vps/VPSControlView";
import { WorkspaceSidebar } from "./features/workspaces/WorkspaceSidebar";

type Tab = "chat" | "files" | "vps" | "providers" | "plugins" | "usage";

export function App() {
  const [booting, setBooting] = useState(true);
  const [user, setUser] = useState<User | null>(null);
  const [approvalOrigin, setApprovalOrigin] = useState("");
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [activeWorkspaceId, setActiveWorkspaceId] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("chat");
  const [pendingApproval, setPendingApproval] = useState<Tier2ApprovalChallenge | null>(null);

  const loadWorkspaces = useCallback(async () => {
    const { workspaces: list } = await api.listWorkspaces();
    setWorkspaces(list);
    setActiveWorkspaceId((prev) => (prev && list.some((w) => w.id === prev) ? prev : list[0]?.id ?? null));
  }, []);

  useEffect(() => {
    let cancelled = false;
    void api
      .me()
      .then(async ({ user: u, broker_approval_origin }) => {
        if (cancelled) return;
        setUser(u);
        setApprovalOrigin(broker_approval_origin);
        await loadWorkspaces();
      })
      .catch(() => {
        if (!cancelled) setUser(null);
      })
      .finally(() => {
        if (!cancelled) setBooting(false);
      });
    return () => {
      cancelled = true;
    };
  }, [loadWorkspaces]);

  if (booting) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400">
        Loading Deified Hermes…
      </div>
    );
  }

  if (!user) {
    return (
      <LoginView
        onAuthenticated={(u, origin) => {
          setUser(u);
          setApprovalOrigin(origin);
          void loadWorkspaces();
        }}
      />
    );
  }

  const tabs: Array<{ id: Tab; label: string }> = [
    { id: "chat", label: "Chat" },
    { id: "files", label: "Files" },
    ...(user.role !== "viewer" ? [{ id: "vps" as Tab, label: "VPS" }] : []),
    ...(user.role === "owner" ? [{ id: "providers" as Tab, label: "Providers" }] : []),
    { id: "plugins", label: "Plugins" },
    { id: "usage", label: "Usage & Audit" },
  ];

  async function handleLogout() {
    await api.logout().catch(() => {});
    setUser(null);
    setWorkspaces([]);
    setActiveWorkspaceId(null);
    setPendingApproval(null);
  }

  return (
    <div className="flex h-screen flex-col bg-slate-950 text-slate-100">
      <header className="flex items-center justify-between border-b border-slate-800 bg-slate-900/90 px-4 py-2.5">
        <div className="flex items-center gap-4">
          <span className="font-semibold tracking-tight text-emerald-400">Deified Hermes</span>
          <nav className="flex items-center gap-1" aria-label="Main navigation">
            {tabs.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  tab === item.id
                    ? "bg-emerald-500/15 text-emerald-300"
                    : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>
        </div>

        <div className="flex items-center gap-3 text-xs">
          {pendingApproval && (
            <button
              type="button"
              onClick={() => setTab("vps")}
              className="rounded-full border border-amber-500/50 bg-amber-500/15 px-2.5 py-1 font-medium text-amber-200"
            >
              Tier 2 Approval Pending
            </button>
          )}
          <span className="text-slate-300">{user.display_name}</span>
          <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] uppercase text-emerald-300">
            {user.role}
          </span>
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="rounded-lg border border-slate-700 px-2.5 py-1 text-slate-300 hover:border-slate-500"
          >
            Sign Out
          </button>
        </div>
      </header>

      <div className="flex min-h-0 flex-1">
        <WorkspaceSidebar
          user={user}
          workspaces={workspaces}
          activeId={activeWorkspaceId}
          onSelect={setActiveWorkspaceId}
          onCreated={(ws) => {
            setWorkspaces((prev) => [ws, ...prev]);
            setActiveWorkspaceId(ws.id);
          }}
          onWiped={(id) => {
            setWorkspaces((prev) => {
              const next = prev.filter((w) => w.id !== id);
              setActiveWorkspaceId(next[0]?.id ?? null);
              return next;
            });
          }}
        />

        <main className="min-h-0 flex-1 overflow-y-auto">
          {tab === "providers" && user.role === "owner" ? (
            <ProvidersView />
          ) : tab === "plugins" ? (
            <PluginsView user={user} />
          ) : tab === "usage" ? (
            <UsageAuditView user={user} workspaceId={activeWorkspaceId} />
          ) : !activeWorkspaceId ? (
            <div className="flex h-full items-center justify-center text-sm text-slate-500">
              Select or create a workspace to begin.
            </div>
          ) : tab === "chat" ? (
            <ChatRoomView
              user={user}
              workspaceId={activeWorkspaceId}
              onApprovalRequested={setPendingApproval}
            />
          ) : tab === "files" ? (
            <FilesView user={user} workspaceId={activeWorkspaceId} />
          ) : (
            <VPSControlView
              user={user}
              workspaceId={activeWorkspaceId}
              brokerApprovalOrigin={approvalOrigin}
              pendingApproval={pendingApproval}
              onPendingApproval={setPendingApproval}
            />
          )}
        </main>
      </div>
    </div>
  );
}
