<script lang="ts">
  import { errorMessage, updates } from "../api";

  // A newer version, whose update information the owner signed
  // (docs/spec/update.md §8). Without `ondismiss`, no "Not now".
  let {
    version,
    notes,
    ondismiss,
  }: { version: string; notes: string; ondismiss?: () => void } = $props();

  let busy = $state(false);
  let said = $state("");
  let failed = $state(false);

  async function update() {
    busy = true;
    said = "";
    failed = false;
    try {
      // Returns only when ZeroPass was not updated: when it is, the
      // installer ends this application.
      said = await updates.install();
    } catch (caught) {
      said = errorMessage(caught);
      failed = true;
    } finally {
      busy = false;
    }
  }
</script>

<div class="offer">
  <p class="title">ZeroPass {version} is available.</p>
  <p class="muted small">What is new: <span class="mono notes">{notes}</span></p>
  {#if busy}
    <p class="notice info" role="status">
      Downloading ZeroPass {version}. Then Windows asks for administrator
      rights, ZeroPass closes while the new version is installed, and the
      setup offers to open it.
    </p>
  {/if}
  {#if said}
    <p class="notice" class:error={failed} class:info={!failed} role={failed ? "alert" : "status"}>
      {said}
    </p>
  {/if}
  <div class="actions">
    <button class="button primary" onclick={() => void update()} disabled={busy}>
      {busy ? "Updating…" : "Update"}
    </button>
    {#if ondismiss}
      <button class="button" onclick={ondismiss} disabled={busy}>Not now</button>
    {/if}
  </div>
</div>

<style>
  .offer {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .title {
    margin: 0;
    font-weight: 600;
  }

  .small {
    margin: 0;
    font-size: 12px;
  }

  .notes {
    overflow-wrap: anywhere;
    user-select: all;
  }

  .actions {
    display: flex;
    gap: 8px;
  }
</style>
