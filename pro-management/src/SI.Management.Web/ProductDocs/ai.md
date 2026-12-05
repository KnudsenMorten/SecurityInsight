# AI in SecurityInsight

SecurityInsight can use AI for a few tasks: placing assets that its rules cannot place, the AI summary in the report
mail, the privilege tier catalog and the web chat (SecurityInsight Pro). AI is optional. Every AI feature is off until
a person switches it on, in both editions.

## Off by default

- **On a new installation every AI feature is off:** the AI switch is not set and each feature's own switch is off.
  *Configuration > Settings > AI* has one switch for the whole installation (*AI integration*). Set the AI switch to Off
  and it wins over every other AI switch: no engine, no AI summary and no tier catalog build uses AI. While it is not
  set, each feature's own switch decides.
- **Your own Azure OpenAI.** When AI is on, SecurityInsight sends its requests to *your* Azure OpenAI resource and
  signs in with its own managed identity, so no key is needed. You or your support partner give that identity its role
  on the resource; SecurityInsight never gives it to itself. See [Identities and permissions](identities-and-permissions).
- **No connection, no failed run.** When the AI summary is on but the Azure OpenAI connection is not set, the run says so
  once and builds the Top 50 lists without the summary.
- **Identities never use AI.** Identity classification uses rules only.

## What is sent

With AI switched on, an asset is asked about only when the facts that decide its answer changed. Up to 25 assets go in
one request, with only those facts. Raw device data is never sent. An AI request is tried at most twice, and a request
the service refuses is not sent again.

## The daily limit

A daily token limit caps what the engines' AI requests can cost; the web chat has per-person limits. The limit is next
to the AI switch, with what it costs per day.

| | |
|---|---|
| Setting | *AI daily limit (tokens)* |
| Default | 200,000 tokens a day. At a large model's list price that is at most about USD 2 a day. |
| Counted | Every AI request of every engine, per installation, per UTC day. |
| At the limit | No more AI requests are sent until the next UTC day. The runs go on: assets that were not asked are placed by the rules only. SecurityInsight writes one warning in the run log, and Invardia support receives an alert. |
| Never unlimited | An empty value, 0 or a value that is not a number means the default. |

The web chat does not count against this limit. Instead, by default each person may ask at most 20 questions a minute,
and at most 2 at the same time; a question past either limit is refused at once.

The limit applies only when AI is switched on. Raise it only when you have switched AI on, seen a few runs and want
more AI answers per day.

## Support and AI

Support can switch the AI summary and each engine's AI switch off for your installation through the update, never on.
