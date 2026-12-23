#!/usr/bin/env node

let eventName = 'PreToolUse';

/**
 * Deny without any help from src, which may be missing, half copied or empty.
 * Exit code 2 is the blocking signal for hooks. The JSON covers hosts that read stdout.
 * @param {string} reason
 */
function failClosed(reason) {
  console.error(reason);
  console.log(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: eventName,
      permissionDecision: 'deny',
      permissionDecisionReason: reason,
    },
  }));
  process.exit(2);
}

let guard;
try {
  // Loaded here, not with a static import: when the installed runtime is missing or half
  // copied, a static import ends the process before any answer is written, and the host
  // then runs the tool call unchecked.
  guard = await import('../src/guard/hook.js');
  for (const name of ['denyHook', 'evaluateHook', 'readHookInput']) {
    if (typeof guard[name] !== 'function') throw new Error(`missing export ${name}`);
  }
} catch (error) {
  failClosed(`VibeGuard failed closed: its runtime could not load (${error.code || error.message}). Reinstall VibeGuard.`);
}

const { denyHook, evaluateHook, readHookInput } = guard;
try {
  const payload = await readHookInput();
  eventName = payload?.hook_event_name || payload?.hookEventName || eventName;
  const verdict = evaluateHook(payload);
  // A deny or an ask both carry output; a plain allow prints nothing.
  if (verdict.output) console.log(JSON.stringify(verdict.output));
} catch (error) {
  // A guard that cannot finish its check must not wave the action through.
  // A missing baseline is handled inside evaluateHook, so only real failures land here.
  let answer;
  try {
    answer = JSON.stringify(denyHook(`VibeGuard failed closed: ${error.message}`, eventName));
  } catch {
    failClosed(`VibeGuard failed closed: ${error.message}`);
  }
  console.log(answer);
}
