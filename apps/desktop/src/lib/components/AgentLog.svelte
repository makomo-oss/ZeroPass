<script lang="ts">
  // The "AI sign-ins" screen (docs/spec/broker.md §8.3): the sign-in
  // requests of AI agents on every device of the vault, the newest first,
  // and revoking those that still wait, are approved, or are signing in. Revoking
  // asks for no confirmation: it only ever takes something away.
  import { agentOutcome, agents, errorMessage, isCommandError, type AgentRecord } from "../api";

  let { onchanged }: { onchanged: () => void } = $props();

  /** How often the log is read again while the screen is open. */
  const REFRESH_MS = 2000;
  /** How many records are shown. */
  const LIMIT = 100;

  let records: AgentRecord[] = $state([]);
  let loaded = $state(false);
  let busy = $state(false);
  let error = $state("");
  let message = $state("");

  let revocable = $derived(records.filter((record) => record.revocable));

  async function load() {
    try {
      records = await agents.log(LIMIT);
      loaded = true;
    } catch (caught) {
      if (isCommandError(caught) && caught.code === "Locked") {
        onchanged();
      } else {
        error = errorMessage(caught);
      }
    }
  }

  async function revoke(record?: AgentRecord) {
    busy = true;
    error = "";
    message = "";
    try {
      await agents.revoke(record?.id);
      const elsewhere = record ? !record.here : revocable.some((open) => !open.here);
      message = record ? "Revoked." : "Every open request was revoked.";
      if (elsewhere) message += " A request another device received ends when that device syncs with this one.";
      await load();
    } catch (caught) {
      error = errorMessage(caught);
    } finally {
      busy = false;
    }
  }

  function when(ms: number): string {
    return new Date(ms).toLocaleString(undefined, { dateStyle: "short", timeStyle: "medium" });
  }

  $effect(() => {
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(timer);
  });
</script>

<section class="agent-log">
  <header>
    <h2>AI sign-ins</h2>
    <button
      class="button small danger"
      onclick={() => void revoke()}
      disabled={busy || revocable.length === 0}
      data-testid="revoke-all"
      title="End every request that waits, is approved, or is signing in">Revoke all</button
    >
  </header>

  <p class="muted">
    The requests AI agents made to sign in with your logins, on every device of this vault, the newest
    first. Revoke a request that waits, was approved, or is signing in: it ends at once on the device
    that received it, or when that device next syncs with this one.
  </p>

  {#if message}
    <p class="notice" role="status">{message}</p>
  {/if}

  {#if loaded && records.length === 0}
    <p class="muted" data-testid="agent-log-empty">No AI agent has asked to sign in yet.</p>
  {/if}

  <ul class="list">
    {#each records as record (record.id)}
      <li class="card entry" data-testid="agent-record" data-request={record.id}>
        <div class="what">
          <strong class="site">{record.origin}</strong>
          <span>{record.username ? `${record.title} · ${record.username}` : record.title}</span>
          <span class="muted small">
            {when(record.requested_ms)} · “{record.agent || "(no name)"}” (the name it gives itself) · on {record.requested_on ||
              "an unknown device"}
          </span>
          <span class="state" data-testid="agent-record-state">{agentOutcome(record)}</span>
        </div>
        {#if record.revocable}
          <button class="button small" onclick={() => void revoke(record)} disabled={busy} data-testid="revoke"
            >Revoke</button
          >
        {/if}
      </li>
    {/each}
  </ul>

  {#if error}
    <p class="notice error" role="alert">{error}</p>
  {/if}
</section>

<style>
  .agent-log {
    display: flex;
    flex-direction: column;
    gap: 14px;
    max-width: 760px;
  }

  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .small {
    font-size: 12px;
  }

  .list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .entry {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 10px 14px;
    box-shadow: none;
  }

  .what {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .site {
    font-family: var(--mono, monospace);
    overflow-wrap: anywhere;
  }

  .state {
    font-weight: 600;
  }
</style>
