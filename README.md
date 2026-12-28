# Open Safe Agent Protocol — TypeScript / Node.js SDK (`@opensafeagentprotocol/sdk`)

Zero-dependency TypeScript & Node.js 20+ SDK for making any Support or SRE AI agent (Vercel AI SDK, LangChain.js, OpenAI Agents JS, Mastra, Copilot extensions) **OSAP v1.3 Level 2 compliant**.

## Install

```sh
npm install @opensafeagentprotocol/sdk
```

Needs Node.js 20 or newer. The package: [`@opensafeagentprotocol/sdk`](https://www.npmjs.com/package/@opensafeagentprotocol/sdk) at npm.

## Usage

```ts
import { buildManifest, buildActionProposal, OSAPClient } from "@opensafeagentprotocol/sdk";

const manifest = buildManifest({
  agent_id: "contoso.checkout-sre",
  agent_name: "checkout-sre",
  vendor: "Contoso SRE",
  provider: "a2a_v1",
  agent_version: "1.0.0",
  endpoint: "https://checkout-sre.contoso.com/a2a",
  auth_mode: "per_agent_hmac",
  allowed_resources: ["checkout-*"],
  capabilities: ["apps.probe_health", "apps.restart_revision"],
});

const client = new OSAPClient({
  baseUrl: "https://control-plane.example.com",
  tenantId: "tenant_example",
  agentKey: "checkout-sre",
  hmacSecret: process.env.OSAP_AGENT_SECRET!,
});

const proposal = await client.proposeAction({
  capability: "apps.restart_revision",
  targetResource: "checkout-api",
  arguments: { app_name: "checkout-api" },
  rationale: "HTTP 503 worker_pool_wedged confirmed by live probe.",
  rollbackPlan: "Shift 100% traffic to prior healthy revision.",
});
```

## Make One Approved Change Yourself (v1.1)

With a permit, your agent makes an approved change with its own tools. It has no write access before the approval and none afterwards.

```ts
const permit = await client.waitForPermit(proposal.permit_id); // a person approves, then the access opens
try {
  await restartTheService(permit.target_resource);             // exactly this change, and only until permit.until
} finally {
  await client.reportDone(proposal.permit_id, "Restarted it."); // the access closes at once
}
```

## Say How Much Your Agent Used (v1.2)

Optional. It lets a company follow all its agents and set a limit. Send numbers only, never prompts or answers.

```ts
await client.reportUsage([
  { id: "call-7f3a", at: "2026-01-31T09:30:00Z", model: "example-model", tokens_in: 5200, tokens_out: 900, tokens_cached: 4000 },
  { id: "job-1042", at: "2026-01-31T09:41:00Z", work_seconds: 640, investigations: 1 },
]); // { accepted: 2, already_known: 0 }
```

Give each record an ID of your own. After an error or a timeout, send the same records again: each ID counts once. If your agent runs in the customer's cloud, OpenTelemetry is the better way, because the customer can check those numbers. See [OSAP v1.2](https://github.com/OpenSafeAgentProtocol/specification/blob/main/spec/OSAP-v1.2.md).

## Did My Change Happen? (v1.3)

Optional. You asked for a change and lost the answer, or you take a case over from another agent. Read what is known before you change anything:

```ts
for (const change of await client.listOpenOperations("case_42")) { // after a lost answer: { includeResolved: true }
  console.log(change.actuation_id, change.execution_outcome);      // act_01 unknown
}

let status = await client.operationStatus("case_42", "act_01");
status = await client.operationStatus("case_42", "act_01", status); // later: never goes back to an older answer

// Point to evidence, with a reference that the control plane gave you. It settles nothing.
await client.submitEvidence({ caseReference: "case_42", actuationId: "act_01", evidenceRef: "ev_01", submissionId: "my-note-1" });
```

- **An error never means that nothing is open.** The list follows every page. It throws when a page fails or does not name the profile `osap.outcome.v1`. Then make no conflicting change.
- **No answer permits a retry.** While the outcome is open, wait and read again. This SDK has no function that says you may send a change again.
- An older status never replaces a newer one. The same revision with other content throws.

No control plane has implemented this part yet, and interoperability is not tested. See [OSAP v1.3](https://github.com/OpenSafeAgentProtocol/specification/blob/main/spec/OSAP-v1.3.md).

## Run Tests

```bash
npm test
```

## License

[MITNC-1.0](LICENSE): MIT-style rights for everyone except Anthropic, PBC and its affiliates, as the license defines them. It is source-available and not an OSI-approved open source license. Copies that were released under Apache 2.0 before, such as version 1.3.0 of the SDKs, stay under Apache 2.0.
