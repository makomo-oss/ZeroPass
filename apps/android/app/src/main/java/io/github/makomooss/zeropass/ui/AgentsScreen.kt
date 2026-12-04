package io.github.makomooss.zeropass.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.delay
import uniffi.zp_ffi.AgentRequestInfo
import uniffi.zp_ffi.AgentState
import uniffi.zp_ffi.Domain

/**
 * The sign-in requests that AI agents made on the other devices of the vault
 * (docs/spec/broker.md §6.3): they come here with sync. A request that waits
 * can be approved (the phone's screen lock or biometrics confirm it, or the
 * master password on a phone without them) or denied; the device that
 * received it follows when sync brings the answer there.
 */
@Composable
fun AgentsScreen(model: VaultModel) {
    val state = model.state
    val requests = state.agents ?: return
    BackHandler(onBack = model::hideAgents)
    // The time left, counted down between the readings of the audit log.
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(1_000)
            now = System.currentTimeMillis()
        }
    }
    val elapsed = (now - state.agentsAt).coerceAtLeast(0)
    val left = { request: AgentRequestInfo -> request.remainingMs.toLong() - elapsed }
    val hardware = state.domain(Domain.TOTP)?.available == true || state.domain(Domain.PASSKEY)?.available == true
    val waiting = requests.filter {
        it.state == AgentState.PENDING && !it.here && it.decidedMs == 0UL && left(it) > 0
    }
    Page {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text("AI sign-in requests", style = MaterialTheme.typography.headlineSmall, modifier = Modifier.weight(1f))
            TextButton(onClick = model::hideAgents, modifier = Modifier.testTag("agents-back")) { Text("Back") }
        }
        Text(
            "When an AI agent asks one of your other devices to sign you in to a site, the request comes here with sync. " +
                "Answer it here when you are away from that device.",
            style = MaterialTheme.typography.bodySmall,
        )
        OutlinedButton(onClick = model::syncForAgents, modifier = Modifier.testTag("agents-sync")) { Text("Sync now") }
        if (waiting.isEmpty()) {
            Text("No request waits for an answer.", modifier = Modifier.testTag("agents-none"))
        }
        waiting.forEach { WaitingRequest(model, it, left(it), hardware) }
        val recent = requests.filter { it !in waiting }
        if (recent.isNotEmpty()) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("Recent requests", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                if (recent.any { revocable(it, now) }) {
                    TextButton(
                        onClick = { model.revokeAgent(null) },
                        enabled = state.busy == null,
                        modifier = Modifier.testTag("agents-revoke-all"),
                    ) { Text("Revoke all") }
                }
            }
            recent.forEach {
                Record(it, left(it), revocable(it, now), enabled = state.busy == null) { model.revokeAgent(it) }
                HorizontalDivider()
            }
        }
    }
}

@Composable
private fun WaitingRequest(model: VaultModel, request: AgentRequestInfo, leftMs: Long, hardware: Boolean) {
    var password by rememberSaveable(request.id) { mutableStateOf("") }
    Card(Modifier.fillMaxWidth().testTag("agent-request")) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Sign-in request from an AI agent", style = MaterialTheme.typography.titleMedium)
            Text("An AI agent asks to sign in to this site as you.")
            Detail("Site") {
                Text(request.origin, fontFamily = FontFamily.Monospace)
                if (request.origin.startsWith("http:")) {
                    Text("This site does not use HTTPS.", color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.SemiBold)
                }
            }
            Detail("Login") { Text(loginOf(request)) }
            Detail("Requested by") {
                Text(request.agent.ifEmpty { "(no name)" })
                Text(
                    "(the name it gives itself; ZeroPass cannot check it)",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Detail("Requested on") { Text(request.requestedOn) }
            Detail("Expires in") { Text(minutes(leftMs), fontFamily = FontFamily.Monospace) }
            Text(
                "If you approve, ZeroPass signs in to this site for the AI, once, within 2 minutes: in the AI's " +
                    "browser, it opens the sign-in page, fills in this login's user name and password, sends them and " +
                    "checks that it worked. If the site asks for a one-time code, ZeroPass asks you again first. The AI " +
                    "is not given the password. After signing in, the AI can use your account on this site.",
            )
            Text("Approve only if you asked an AI agent to sign in just now.", fontWeight = FontWeight.SemiBold)
            if (!hardware) SecretField(password, { password = it }, "Master password", "agent-password")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { model.decideAgent(request, approve = false) },
                    enabled = model.state.busy == null,
                    modifier = Modifier.testTag("agent-deny"),
                ) { Text("Deny") }
                Button(
                    onClick = {
                        model.decideAgent(request, approve = true, masterPassword = password)
                        password = ""
                    },
                    enabled = model.state.busy == null && (hardware || password.isNotEmpty()),
                    modifier = Modifier.testTag("agent-approve"),
                ) { Text("Approve") }
            }
        }
    }
}

@Composable
private fun Detail(label: String, value: @Composable () -> Unit) {
    Row(Modifier.fillMaxWidth()) {
        Text(label, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.width(112.dp))
        Column(Modifier.weight(1f)) { value() }
    }
}

/**
 * How long after it was made a request may still be open: 2 minutes to
 * answer, 2 to start signing in, 3 to sign in.
 */
private const val OPEN_FOR_MS = 7 * 60_000L

/**
 * Whether revoking a request may still end something: it was approved (or
 * answered here, which may be an approval) and its device may not have
 * signed in yet (docs/spec/broker.md §8.3).
 */
private fun revocable(request: AgentRequestInfo, now: Long): Boolean {
    val answered = request.state == AgentState.APPROVED ||
        request.state == AgentState.SIGNING_IN ||
        (request.state == AgentState.PENDING && request.decidedMs != 0UL)
    return answered && now < request.requestedMs.toLong() + OPEN_FOR_MS
}

/** One request of the audit log. */
@Composable
private fun Record(
    request: AgentRequestInfo,
    leftMs: Long,
    revocable: Boolean,
    enabled: Boolean,
    onRevoke: () -> Unit,
) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp).testTag("agent-record"), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("${request.origin} · ${loginOf(request)}", style = MaterialTheme.typography.bodyMedium)
            Text(
                listOf(
                    outcome(request, leftMs),
                    "“${request.agent.ifEmpty { "(no name)" }}” on ${request.requestedOn}",
                    DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(request.requestedMs.toLong())),
                ).joinToString(" · "),
                style = MaterialTheme.typography.bodySmall,
            )
        }
        if (revocable) {
            TextButton(onClick = onRevoke, enabled = enabled, modifier = Modifier.testTag("agent-revoke")) { Text("Revoke") }
        }
    }
}

private fun loginOf(request: AgentRequestInfo): String =
    if (request.username.isEmpty()) request.title else "${request.title} · ${request.username}"

/** `m:ss`, rounded up. */
private fun minutes(ms: Long): String {
    val seconds = (ms.coerceAtLeast(0) + 999) / 1000
    return "%d:%02d".format(seconds / 60, seconds % 60)
}

/** Why ZeroPass could not sign in, in a few words (docs/spec/broker.md §7.4). */
private fun failureWords(failure: String): String = when (failure) {
    "no_form" -> "no sign-in page found"
    "needs_user" -> "a step only you can take"
    "not_sent" -> "the form could not be sent"
    "left" -> "the tab was closed"
    "timeout" -> "it took too long"
    else -> "the site did not accept it"
}

private fun outcome(request: AgentRequestInfo, leftMs: Long): String {
    val by = when {
        request.decidedHere -> " here"
        request.decidedBy.isNotEmpty() && request.decidedBy != request.requestedOn -> " on ${request.decidedBy}"
        else -> ""
    }
    return when (request.state) {
        AgentState.PENDING -> when {
            request.decidedMs != 0UL -> "Answered$by; ${request.requestedOn} follows when it syncs"
            leftMs <= 0 -> "Not answered in time"
            else -> "Waits"
        }
        AgentState.APPROVED -> "Approved$by, not started yet"
        AgentState.SIGNING_IN -> "Approved$by; ZeroPass is signing in"
        AgentState.SIGNED_IN -> "Approved$by; ZeroPass signed in"
        AgentState.FAILED -> "Approved$by; ZeroPass could not sign in: ${failureWords(request.failure)}"
        AgentState.USED -> "Approved$by, filled in"
        AgentState.DENIED -> "Denied$by"
        AgentState.EXPIRED -> "Expired"
        AgentState.CANCELLED -> "Cancelled by the agent"
        AgentState.REVOKED -> "Revoked"
    }
}
