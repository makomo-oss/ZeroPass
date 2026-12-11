<script lang="ts">
  import { onMount } from "svelte";

  import { watchActivity } from "./lib/activity";
  import {
    agents,
    api,
    domainState,
    errorMessage,
    updates,
    type AgentRequest,
    type AppInfo,
    type Status,
    type UpdateStatus,
  } from "./lib/api";
  import AgentApproval from "./lib/components/AgentApproval.svelte";
  import UpdateOffer from "./lib/components/UpdateOffer.svelte";
  import Splash from "./lib/screens/Splash.svelte";
  import Unlock from "./lib/screens/Unlock.svelte";
  import Vault from "./lib/screens/Vault.svelte";
  import Welcome from "./lib/screens/Welcome.svelte";

  /** How often the state of the vault is asked for: it locks itself. */
  const POLL_MS = 5000;
  /**
   * How often the sign-in requests of AI agents are looked at. The Rust side
   * asks the daemon every second, also while this window is hidden, and
   * brings it to the front when one arrives; this reads what it learned.
   */
  const AGENT_POLL_MS = 1000;

  let status: Status | null = $state(null);
  let info: AppInfo | null = $state(null);
  let failure = $state("");
  let reportedReady = false;
  let polling = false;

  let agentRequests: AgentRequest[] = $state([]);
  /** The request on the approval screen, as it was when the screen opened. */
  let approving: AgentRequest | null = $state(null);
  /** Requests whose approval screen was closed: not opened again. */
  const closed = new Set<string>();

  /** A newer version, found when the application opened, until dismissed. */
  let offer: Extract<UpdateStatus, { status: "available" }> | null = $state(null);

  // Once the first screen is drawn, as zp-update checks when ZeroPass opens:
  // not if that is turned off, nor within 20 hours of the last check
  // (docs/spec/update.md §8). What fails is not shown: the settings screen
  // checks on request.
  async function checkForUpdates() {
    try {
      const found = await updates.check(true);
      if (found.status === "available") offer = found;
    } catch {
      // Nothing to offer.
    }
  }
  let hardware = $derived(
    status !== null &&
      (domainState(status, "totp")?.available === true ||
        domainState(status, "passkey")?.available === true),
  );

  async function pollAgents() {
    try {
      agentRequests = await agents.requests();
    } catch {
      return;
    }
    if (approving === null) {
      const waiting = agentRequests.find(
        (request) => request.state === "pending" && !closed.has(request.id),
      );
      if (waiting) {
        // Whether Windows Hello is there decides how the user is checked.
        await refresh();
        approving = waiting;
      }
    }
  }

  function closeApproval() {
    if (approving) closed.add(approving.id);
    approving = null;
  }

  type Screen = "loading" | "failure" | "welcome" | "unlock" | "vault";
  let screen: Screen = $derived.by(() => {
    if (failure) return "failure";
    if (status === null) return "loading";
    if (!status.exists) return "welcome";
    return domainState(status, "password")?.unlocked ? "vault" : "unlock";
  });

  async function refresh() {
    if (polling) return;
    polling = true;
    try {
      status = await api.status();
      failure = "";
    } catch (caught) {
      failure = errorMessage(caught);
    } finally {
      polling = false;
    }
  }

  async function lockAll() {
    try {
      await api.lock();
    } finally {
      await refresh();
    }
  }

  onMount(() => {
    api
      .appInfo()
      .then((found) => (info = found))
      .catch(() => {});
    void refresh();
    // The state of the vault is asked for without using its keys (Status),
    // so this polling never holds off the auto-lock; what reads items does
    // so only while the user is active (lib/activity.ts).
    const stopWatching = watchActivity();
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void refresh();
    }, POLL_MS);
    const onFocus = () => void refresh();
    window.addEventListener("focus", onFocus);
    const agentTimer = setInterval(() => void pollAgents(), AGENT_POLL_MS);
    return () => {
      clearInterval(agentTimer);
      clearInterval(timer);
      window.removeEventListener("focus", onFocus);
      stopWatching();
    };
  });

  // The first real screen is drawn: report it once (start-up time).
  $effect(() => {
    if (screen !== "loading" && !reportedReady) {
      reportedReady = true;
      requestAnimationFrame(() => {
        void api.uiReady().then(checkForUpdates);
      });
    }
  });
</script>

{#if screen === "loading"}
  <Splash />
{:else if screen === "failure"}
  <main class="failure">
    <div class="card panel">
      <h2>ZeroPass cannot reach its vault</h2>
      <p class="notice error">{failure}</p>
      <button class="button primary" onclick={() => void refresh()}>Try again</button>
    </div>
  </main>
{:else if screen === "welcome"}
  <Welcome
    vaultPath={info?.vault_path ?? ""}
    oncreated={(created) => (status = created)}
    onjoined={() => void refresh()}
  />
{:else if screen === "unlock"}
  <Unlock onunlocked={() => void refresh()} />
{:else if screen === "vault" && status}
  <Vault {status} {info} onlock={() => void lockAll()} onchanged={() => void refresh()} />
{/if}

{#if offer}
  <aside class="card update" aria-label="Update">
    <UpdateOffer version={offer.version} notes={offer.notes} ondismiss={() => (offer = null)} />
  </aside>
{/if}

{#if approving}
  {#key approving.id}
    <AgentApproval
      request={approving}
      live={agentRequests.find((request) => request.id === approving?.id)}
      {hardware}
      onclose={closeApproval}
    />
  {/key}
{/if}

<style>
  .failure {
    height: 100%;
    display: grid;
    place-items: center;
    padding: 24px;
  }

  /* Over the window, in a corner: what is under it stays where it is. */
  .update {
    position: fixed;
    right: 16px;
    bottom: 16px;
    z-index: 10;
    width: min(400px, calc(100% - 32px));
    padding: 16px;
  }

  .panel {
    width: min(460px, 100%);
    padding: 24px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
</style>
