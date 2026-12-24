# Terminal demo transcript (mock provider)

A recorded run of [`scripts/demo-cli.sh`](../../scripts/demo-cli.sh) on the mock provider, all twelve steps passing. It holds no key and no code beyond what the synthetic `fixtures/kavachbank` project shows: the payload previews are the pseudonymised slices the tool prepares for a model.

Reproduce it:

```console
$ NO_COLOR=1 scripts/demo-cli.sh --auto --provider mock --out /tmp/codekavach-demo
```

Scan ids, timings, file sizes and counts differ from run to run and between versions of the tool. A full run takes a few minutes on a busy machine.

```text
   ____          _      _  __                _
  / ___|___   __| | ___| |/ /__ ___   ____ _| |__
 | |   / _ \ / _` |/ _ \ ' // _` \ \ / / _` | '_ \
 | |__| (_) | (_| |  __/ . \ (_| |\ V / (_| | | | |
  \____\___/ \__,_|\___|_|\_\__,_| \_/ \__,_|_| |_|
  privacy-preserving, LLM-assisted secure code review   (terminal walkthrough)
  provider: mock
  the mock answers on this machine: no key, no network.

== Step 1: Version ==
Start with what is installed.
$ codekavach --version
codekavach 0.1.0.dev0
  proves: the CLI is installed and versioned

== Step 2: Doctor: is this machine ready? ==
One command checks runtime, parsers, storage, engines and providers.
$ codekavach doctor
PASS  runtime:python              3.12.16
PASS  runtime:package             0.1.0.dev0
PASS  runtime:platform            Linux x86_64, stdout utf-8
PASS  config:valid                profile none, 0 warnings
PASS  storage:state-dir           does not exist yet and can be created
SKIP  storage:artefacts           not available in this build
PASS  storage:database            no database yet; the first scan creates it
PASS  parsing:grammar:python      grammar loads, version 0.9.0
PASS  parsing:grammar:javascript  grammar loads, version 0.9.0
PASS  parsing:grammar:typescript  grammar loads, version 0.9.0
PASS  parsing:grammar:java        grammar loads, version 0.9.0
PASS  parsing:grammar:go          grammar loads, version 0.9.0
PASS  parsing:grammar:kotlin      grammar loads, version 0.9.0
PASS  parsing:grammar:php         grammar loads, version 0.9.0
PASS  parsing:grammar:csharp      grammar loads, version 0.9.0
PASS  parsing:grammar:ruby        grammar loads, version 0.9.0
PASS  parsing:grammar:c           grammar loads, version 0.9.0
PASS  parsing:grammar:cpp         grammar loads, version 0.9.0
WARN  privacy:ner-model           name recognition is off: library missing
WARN  secrets:keyring             the keyring backend is insecure and is refused
PASS  plugins:load                every allowed plugin loads
PASS  plugins:pipeline            14 stages resolve into a valid order
PASS  rules:packs                 1 rule pack(s) load
SKIP  engine:bandit               not installed
SKIP  engine:brakeman             left out: its licence attestation is not set
PASS  engine:clang-sa             21.1.8 at /usr/bin/clang
SKIP  engine:clang-tidy           not installed
SKIP  engine:codeql               left out: its licence attestation is not set
SKIP  engine:cppcheck             not installed
SKIP  engine:detekt               not installed
SKIP  engine:devskim              not installed
PASS  engine:dotnet-analysers     6.0.400 at /usr/bin/dotnet
SKIP  engine:eslint-security      not installed
SKIP  engine:external-sarif       not installed
SKIP  engine:flawfinder           not installed
SKIP  engine:gosec                not installed
SKIP  engine:joern                not installed
SKIP  engine:mobsfscan            not installed
SKIP  engine:njsscan              not installed
SKIP  engine:opengrep             not installed
SKIP  engine:pmd                  not installed
SKIP  engine:progpilot            not installed
SKIP  engine:psalm-taint          not installed
SKIP  engine:rubocop-security     not installed
SKIP  engine:security-code-scan   not installed
SKIP  engine:semgrep-ce           not installed
SKIP  engine:spotbugs-fsb         not installed
PASS  provider:mock:configured    kind mock
SKIP  provider:mock:reachable     use --probe-providers
PASS  report:highlighting         Pygments colours the code snippets
PASS  report:templates            the report templates load
PASS  report:theme                the report theme passes its checks
hint  privacy:ner-model           optional: install spaCy and a model such as en_core_web_sm offline
hint  secrets:keyring             install a keyring backend or use passphrase mode
26 passed, 2 warnings, 0 failed, 24 skipped
  proves: every prerequisite is verified up front; optional parts are warnings with an install hint, never silent gaps

== Step 3: Providers: who could review the code ==
Each provider has a locality and a minimum privacy level.
$ codekavach providers list
   id           kind    model        enabled  locality  host             tier    min level  credential    adapter
*  mock         mock    -            yes      local     -                local   L1         not-required  available
   agentrouter  openai  gpt-5.6-sol  yes      remote    agentrouter.org  public  L3         not-set       available
   ollama       ollama  -            yes      local     127.0.0.1        local   L1         not-required  available
mock: Answers on this machine; nothing is sent to a provider.
agentrouter: Intermediary: AgentRouter receives every payload in addition to the vendor of the model and is an additional data processor. Terms not verified: read the retention and training terms of AgentRouter before you send code. The preset sends the client identification headers of the Codex CLI, because the gateway refuses other clients: confirm that the gateway permits this before you use it.
ollama: Runs on this machine; nothing is retained by a third party.
agentrouter: not configured; set CODEKAVACH_AGENTROUTER_API_KEY to the API key, or CODEKAVACH_AGENTROUTER_API_KEY_FILE to the path of a file holding it; the key value is never shown
ollama: not configured; set OLLAMA_HOST to the address of the server and CODEKAVACH_OLLAMA_MODEL to a model it has pulled
default: mock (llm.default_provider = "auto")
  proves: providers are an explicit, inspectable list; local ones never leave the machine

== Step 4: Providers: does the chosen one answer? ==
A constant probe; no code is involved.
$ codekavach providers test mock
provider mock (mock, mock-1): OK in 591 ms
local test double: no network request was made
recorded in ledger as seq 1
  proves: the mock provider answers before any code is prepared

== Step 5: Scan the sample bank ==
A synthetic bank with planted vulnerabilities and secrets. Exit 1 only means findings at or above the threshold.
$ codekavach scan . --provider mock
[ingest] started
[ingest] 29/29
[ingest] finished 0.1s
[parse] started
[analyse-engines] started
[analyse-iac] started
[analyse-secrets] started
[analyse-secrets] 29/29
[analyse-iac] finished 0.3s
[analyse-secrets] finished 0.3s
[parse] 29/29
[analyse-engines] finished 1.0s
[parse] finished 1.1s
[analyse-rules] started
[analyse-sca] started
[analyse-taint] started
[analyse-sca] finished 0.6s
[analyse-rules] 18/18
[analyse-rules] finished 2.8s
[analyse-taint] 18/18
[analyse-taint] finished 3.7s
[aggregate] started
[aggregate] finished 0.0s
[privacy-prepare] started
[privacy-prepare] 59/59
[privacy-prepare] finished 2.2s
[llm-review] started
[llm-review] 1/14
[llm-review] finished 1.6s
[restore] started
[restore] finished 0.3s
[rate] started
[rate] finished 1.0s
[report] started
[report] finished 1.8s
         Scan          
scan_01MAJFQFDAJ73KG007
       MVNSQF4P        
┌──────────┬──────────┐
│ Severity │ Findings │
├──────────┼──────────┤
│ critical │       11 │
│ high     │       26 │
│ medium   │       16 │
│ low      │        6 │
│ info     │        0 │
└──────────┴──────────┘
findings: 59
threshold: high; 37 findings at or above it: failing (exit 1)
LLM provider: mock (local), level L3, payloads recorded: 14, blocked by guard: 0
provider is local/mock: payloads were recorded but not transmitted
report: /tmp/codekavach-demo/kavachbank/codekavach-report/report.html
report: /tmp/codekavach-demo/kavachbank/codekavach-report/report.sarif
report: /tmp/codekavach-demo/kavachbank/codekavach-report/report.json
next: codekavach privacy inspect --scan scan_01MAJFQFDAJ73KG007MVNSQF4P
next: codekavach report --scan scan_01MAJFQFDAJ73KG007MVNSQF4P
error[threshold_exceeded]: 37 findings at or above high
  proves: engines and the model find the planted issues; the summary names the provider and what was recorded

== Step 6: Privacy: what would the model see? ==
The exact payloads prepared for the provider.
$ codekavach privacy inspect . --list
┌────────────────────────────────┬────┬────┬────┬────┬────┬────┬────┬─────┬────┐
│                                │    │    │    │    │    │    │ Ps │     │    │
│                                │    │    │ Lo │    │ Pa │    │ eu │ Pla │    │
│                                │    │    │ ca │ Le │ yl │ To │ do │ ceh │    │
│                                │ Ru │ CW │ ti │ ve │ oa │ ke │ ny │ old │ Led│
│Candidate                       │ le │ E  │ on │ l  │ d  │ ns │ ms │ ers │ ger│
├────────────────────────────────┼────┼────┼────┼────┼────┼────┼────┼─────┼────┤
│cand_01MAJFQP7DZVE1YNTX36B9JAVS │ ta │ CW │ se │ L3 │ 97 │ 17 │ 15 │     │ sen│
│                                │ in │ E- │ rv │    │ 7c │ 6  │    │     │ t  │
│                                │ t. │ 89 │ ic │    │ 0b │    │    │     │    │
│                                │ ht │    │ es │    │ b3 │    │    │     │    │
│                                │ tp │    │ /a │    │ ca │    │    │     │    │
│                                │ _p │    │ pi │    │ cf │    │    │     │    │
│                                │ ar │    │ /a │    │    │    │    │     │    │
│                                │ am │    │ cc │    │    │    │    │     │    │
│                                │ .s │    │ ou │    │    │    │    │     │    │
│                                │ ql │    │ nt │    │    │    │    │     │    │
│                                │    │    │ s. │    │    │    │    │     │    │
│                                │    │    │ py │    │    │    │    │     │    │
│                                │    │    │ :1 │    │    │    │    │     │    │
│                                │    │    │ 1  │    │    │    │    │     │    │
│cand_01MAJFQMETRX1K5621N3Y420GP │ py │ CW │ se │ L3 │ 70 │ 10 │ 15 │     │ sen│
│                                │ .i │ E- │ rv │    │ b8 │ 9  │    │     │ t  │
│                                │ ns │ 63 │ ic │    │ c5 │    │    │     │    │
│                                │ ec │ 9  │ es │    │ a3 │    │    │     │    │
│                                │ ur │    │ /a │    │ 41 │    │    │     │    │
│                                │ e- │    │ pi │    │ b1 │    │    │     │    │
│                                │ di │    │ /h │    │    │    │    │     │    │
│                                │ re │    │ an │    │    │    │    │     │    │
│                                │ ct │    │ dl │    │    │    │    │     │    │
│                                │ -o │    │ er │    │    │    │    │     │    │
│                                │ bj │    │ s. │    │    │    │    │     │    │
│                                │ ec │    │ py │    │    │    │    │     │    │
│                                │ t- │    │ :3 │    │    │    │    │     │    │
│                                │ re │    │ 4  │    │    │    │    │     │    │
│                                │ fe │    │    │    │    │    │    │     │    │
│                                │ re │    │    │    │    │    │    │     │    │
│                                │ nc │    │    │    │    │    │    │     │    │
│                                │ e  │    │    │    │    │    │    │     │    │
│cand_01MAJFQMEXCQNMC87X0KZNQYMJ │ py │ CW │ se │ L3 │ 0c │ 45 │ 9  │     │ sen│
│                                │ .m │ E- │ rv │    │ d3 │    │    │     │ t  │
│                                │ is │ 86 │ ic │    │ 70 │    │    │     │    │
│                                │ si │ 2  │ es │    │ dc │    │    │     │    │
│                                │ ng │    │ /a │    │ c8 │    │    │     │    │
│                                │ -a │    │ pi │    │ 91 │    │    │     │    │
│                                │ ut │    │ /h │    │    │    │    │     │    │
│                                │ ho │    │ an │    │    │    │    │     │    │
│                                │ ri │    │ dl │    │    │    │    │     │    │
│                                │ za │    │ er │    │    │    │    │     │    │
│                                │ ti │    │ s. │    │    │    │    │     │    │
│                                │ on │    │ py │    │    │    │    │     │    │
│                                │    │    │ :3 │    │    │    │    │     │    │
│                                │    │    │ 9  │    │    │    │    │     │    │
│cand_01MAJFQP7DZVE1YNTX36B9JAVT │ ta │ CW │ se │ L3 │ 92 │ 18 │ 16 │     │ sen│
│                                │ in │ E- │ rv │    │ fc │ 6  │    │     │ t  │
│                                │ t. │ 78 │ ic │    │ 54 │    │    │     │    │
│                                │ ht │    │ es │    │ 7e │    │    │     │    │
│                                │ tp │    │ /a │    │ 14 │    │    │     │    │
│                                │ _b │    │ pi │    │ a9 │    │    │     │    │
│                                │ od │    │ /r │    │    │    │    │     │    │
│                                │ y. │    │ ep │    │    │    │    │     │    │
│                                │ sh │    │ or │    │    │    │    │     │    │
│                                │ el │    │ ts │    │    │    │    │     │    │
│                                │ l  │    │ .p │    │    │    │    │     │    │
│                                │    │    │ y: │    │    │    │    │     │    │
│                                │    │    │ 9  │    │    │    │    │     │    │
│cand_01MAJFQMSB8HWBWB4RAVA9RP18 │ py │ CW │ se │ L3 │ 64 │ 42 │ 4  │     │ sen│
│                                │ .w │ E- │ rv │    │ eb │    │    │     │ t  │
│                                │ ea │ 32 │ ic │    │ 7b │    │    │     │    │
│                                │ k- │ 7  │ es │    │ b0 │    │    │     │    │
│                                │ pa │    │ /a │    │ fe │    │    │     │    │
│                                │ ss │    │ pi │    │ f6 │    │    │     │    │
│                                │ wo │    │ /s │    │    │    │    │     │    │
│                                │ rd │    │ ec │    │    │    │    │     │    │
│                                │ -h │    │ ur │    │    │    │    │     │    │
│                                │ as │    │ it │    │    │    │    │     │    │
│                                │ h  │    │ y. │    │    │    │    │     │    │
│                                │    │    │ py │    │    │    │    │     │    │
│                                │    │    │ :1 │    │    │    │    │     │    │
│                                │    │    │ 5  │    │    │    │    │     │    │
└────────────────────────────────┴────┴────┴────┴────┴────┴────┴────┴─────┴────┘
9 more payloads; use --limit 0 to show all
  proves: a payload is a slice with pseudonyms, not the file

== Step 7: Privacy: side by side ==
Original code left, exact payload right.
$ codekavach privacy inspect . --html /tmp/codekavach-demo/inspect.html
candidate cand_01MAJFQP7DZVE1YNTX36B9JAVS rule taint.http_param.sql CWE-89  services/api/accounts.py:11  level L3
payload 977c0bb3cacf  ~176 tokens  pseudonyms 15  placeholders none  ledger: sent
Original (stays on this machine)
services/api/accounts.py
  8 def find_premium_account(conn, account_id):                                 
services/api/accounts.py
  10     cur = conn.cursor()                                                    
  11     cur.execute("SELECT * FROM premium_accounts WHERE id = '%s'" %         
     account_id)                                                                
services/api/handlers.py
  5 from flask import Flask, abort, g, jsonify, request                         
  6                                                                             
  7 import accounts                                                             
  8 import db                                                                   
services/api/handlers.py
  13 from security import require_auth                                          
services/api/handlers.py
  95 @app.route("/api/premium/<account_id>")                                    
  96 @require_auth                                                              
  97 def premium_account(account_id):                                           
  98     conn = db.connect()                                                    
  99     return jsonify(accounts.find_premium_account(conn, account_id))        
Payload (what the provider receives)
   1 # codekavach_payload L3                                                    
   2 # file_1                                                                   
   3 def fn_1(param_2, param_1):                                                
   4 # ... elided ...                                                           
   5     var_1 = param_2.cursor()                                               
   6     var_1.execute("SELECT * FROM tbl_2 WHERE id = '%s'" % param_1)         
   7                                                                            
   8 # file_2                                                                   
   9 from flask import Flask, abort, g, jsonify, request                        
  10                                                                            
  11 import mod_4                                                               
  12 import mod_1                                                               
  13 # ... elided ...                                                           
  14 from mod_3 import mod_2                                                    
  15 # ... elided ...                                                           
  16 @app.route("/file_3/file_4/file_5")                                        
  17 @mod_2                                                                     
  18 def fn_2(param_1):                                                         
  19     param_2 = mod_1.connect()                                              
  20     return jsonify(mod_4.fn_1(param_2, param_1))                           
  21                                                                            
  22 # unresolved_callee                                                        
  23 def fn_1(*args, **param_3): ...                                            
  24 # effects_unknown; derived_syntactic                                       

candidate cand_01MAJFQMETRX1K5621N3Y420GP rule py.insecure-direct-object-reference CWE-639  services/api/handlers.py:34  level L3
payload 70b8c5a341b1  ~109 tokens  pseudonyms 15  placeholders none  ledger: sent
Original (stays on this machine)
services/api/handlers.py
  7 import accounts                                                             
  8 import db                                                                   
services/api/handlers.py
  13 from security import require_auth                                          
services/api/handlers.py
  30 @app.route("/api/accounts/<account_id>/statement")                         
  31 @require_auth                                                              
  32 def account_statement(account_id):                                         
  33     conn = db.connect()                                                    
  34     statement = accounts.get_statement(conn, account_id)                   
Payload (what the provider receives)
   1 # codekavach_payload L3                                                    
   2 # file_2                                                                   
   3 import mod_4                                                               
   4 import mod_1                                                               
   5 # ... elided ...                                                           
   6 from mod_3 import mod_2                                                    
   7 # ... elided ...                                                           
   8 @app.route("/file_3/file_6/file_5/file_7")                                 
   9 @mod_2                                                                     
  10 def fn_3(param_1):                                                         
  11     var_3 = mod_1.connect()                                                
  12     var_4 = mod_4.fn_4(var_3, param_1)                                     
  13                                                                            
  14 # unresolved_callee                                                        
  15 def fn_4(*args, **param_3): ...                                            
  16 # effects_unknown; derived_syntactic                                       

candidate cand_01MAJFQMEXCQNMC87X0KZNQYMJ rule py.missing-authorization CWE-862  services/api/handlers.py:39  level L3
payload 0cd370dcc891  ~45 tokens  pseudonyms 9  placeholders none  ledger: sent
Original (stays on this machine)
services/api/handlers.py
  8 import db                                                                   
services/api/handlers.py
  38 @app.route("/api/accounts/<account_id>/close", methods=["POST"])           
  39 def close_account(account_id):                                             
  40     conn = db.connect()                                                    
Payload (what the provider receives)
  1 # codekavach_payload L3                                                     
  2 # file_2                                                                    
  3 import mod_1                                                                
  4 # ... elided ...                                                            
  5 @app.route("/file_3/file_6/file_5/file_8", methods=["POST"])                
  6 def fn_5(param_1):                                                          
  7     var_3 = mod_1.connect()                                                 

candidate cand_01MAJFQP7DZVE1YNTX36B9JAVT rule taint.http_body.shell CWE-78  services/api/reports.py:9  level L3
payload 92fc547e14a9  ~186 tokens  pseudonyms 16  placeholders none  ledger: sent
Original (stays on this machine)
services/api/handlers.py
  5 from flask import Flask, abort, g, jsonify, request                         
services/api/handlers.py
  11 import reports                                                             
services/api/handlers.py
  13 from security import require_auth                                          
services/api/handlers.py
  102 @app.route("/api/statements/archive/legacy", methods=["POST"])            
  103 @require_auth                                                             
  104 def archive_legacy():                                                     
  105     body = request.get_json()                                             
  106     return jsonify(archive=reports.archive_statements(body["folder"],     
      body["name"]))                                                            
services/api/reports.py
  4 import subprocess                                                           
  5                                                                             
  6                                                                             
  7 def archive_statements(folder, archive_name):                               
services/api/reports.py
  9     subprocess.run(f"zip -r {archive_name} {folder}", shell=True,           
    check=True)                                                                 
Payload (what the provider receives)
   1 # codekavach_payload L3                                                    
   2 # file_2                                                                   
   3 from flask import Flask, abort, g, jsonify, request                        
   4 # ... elided ...                                                           
   5 import mod_5                                                               
   6 # ... elided ...                                                           
   7 from mod_3 import mod_2                                                    
   8 # ... elided ...                                                           
   9 @app.route("/file_3/file_10/file_11/file_12", methods=["POST"])            
  10 @mod_2                                                                     
  11 def fn_7():                                                                
  12     body = request.get_json()                                              
  13     return jsonify(param_6=mod_5.fn_6(body["param_4"], body["const_2"]))   
  14                                                                            
  15 # file_9                                                                   
  16 import subprocess                                                          
  17                                                                            
  18                                                                            
  19 def fn_6(param_4, param_5):                                                
  20 # ... elided ...                                                           
  21     subprocess.run(f"zip -x {param_5} {param_4}", shell=True, check=True)  
  22                                                                            
  23 # unresolved_callee                                                        
  24 def fn_6(*args, **param_3): ...                                            
  25 # effects_unknown; derived_syntactic                                       

candidate cand_01MAJFQMSB8HWBWB4RAVA9RP18 rule py.weak-password-hash CWE-327  services/api/security.py:15  level L3
payload 64eb7bb0fef6  ~42 tokens  pseudonyms 4  placeholders none  ledger: sent
Original (stays on this machine)
services/api/security.py
  3 import hashlib                                                              
services/api/security.py
  13 def hash_password(password):                                               
services/api/security.py
  15     return hashlib.md5(password.encode("utf-8")).hexdigest()               
Payload (what the provider receives)
  1 # codekavach_payload L3                                                     
  2 # file_13                                                                   
  3 import hashlib                                                              
  4 # ... elided ...                                                            
  5 def fn_8(param_7):                                                          
  6 # ... elided ...                                                            
  7     return hashlib.md5(param_7.encode("const_3")).hexdigest()               

9 more payloads; use --limit 0 to show all
  proves: secrets are typed placeholders and identifiers are renamed, on one page that loads nothing from the network

== Step 8: Privacy: audit the ledger ==
Hash chain, payload hashes, and a search for every planted term in every payload.
$ codekavach privacy ledger verify . --check-terms <repo>/fixtures/kavachbank/ground-truth/terms.txt --include-blocked
chain intact: 30 records
payloads: 15 checked, 0 mismatches
terms: 31 checked, 0 skipped (too short), 0 occurrences
verbatim check only; structural leakage is measured by 'codekavach eval leakage'
  proves: no listed secret or domain term occurs verbatim in anything prepared for a model, and an edit to a recorded entry is detected

== Step 9: Privacy: explain a decision ==
Why was a value redacted or renamed?
$ codekavach privacy explain services/api/interest_engine.py
services/api/interest_engine.py: effective level L3 (provider tier local)
decided by base: privacy.level and privacy.min_level
 * base           L3         privacy.level and privacy.min_level
   provider_tier  L1         trust tier local
policy hash a073d9ec7b22ad4e  rule key base:
  proves: the privacy level of any file is explained axis by axis (path, language, rule, classification)

== Step 10: Reports in every format ==
One scan, rendered for different readers.
$ codekavach report . --format html,pdf,sarif,xlsx,docx --output-dir /tmp/codekavach-demo/reports
scan scan_01MAJFQFDAJ73KG007MVNSQF4P (2026-12-23 22:18 UTC, 59 findings)
┌───────┬──────────────────────────────────────────────────────────────┬───────┐
│format │ path                                                         │ size  │
├───────┼──────────────────────────────────────────────────────────────┼───────┤
│html   │ /tmp/codekavach-demo/rep │ 571 kB│
│       │ orts/report.html                                             │       │
│pdf    │ /tmp/codekavach-demo/rep │ 1.9 MB│
│       │ orts/report.pdf                                              │       │
│sarif  │ /tmp/codekavach-demo/rep │ 260 kB│
│       │ orts/report.sarif                                            │       │
│xlsx   │ /tmp/codekavach-demo/rep │ 36 kB │
│       │ orts/report.xlsx                                             │       │
│docx   │ /tmp/codekavach-demo/rep │ 107 kB│
│       │ orts/report.docx                                             │       │
└───────┴──────────────────────────────────────────────────────────────┴───────┘
  proves: one scan yields html,pdf,sarif,xlsx,docx (SARIF is for code scanning, XLSX for triage, DOCX for the client)
    report.docx
    report.html
    report.manifest.json
    report.pdf
    report.sarif
    report.xlsx
    SHA256SUMS

== Step 11: Send findings to GitHub (dry run) ==
Issues and a project board; here only what would change.
$ codekavach sync github . --repo example-org/kavachbank --dry-run
example-org/kavachbank: 50 to create, 0 to update, 0 to reopen, 0 to close (dry 
run: nothing was changed, --apply writes it)
┌───────┬──────────┬───────┬───────────────────────────────────────────────────┐
│action │ severity │ issue │ title                                             │
├───────┼──────────┼───────┼───────────────────────────────────────────────────┤
│skip   │ low      │ -     │ Container 'api' uses a floating image tag.        │
│skip   │ low      │ -     │ Action reference in job 'build' is not pinned to a│
│       │          │       │ commit SHA, so a moved tag changes what runs.     │
│skip   │ low      │ -     │ Base image uses the floating 'latest' tag or no   │
│       │          │       │ tag, so builds are not reproducible and may pull  │
│       │          │       │ an unreviewed image.                              │
│skip   │ low      │ -     │ Hard-coded credential: Razorpay key ID \(masked   │
│       │          │       │ preview rz\*\*\*\*\*\* \(23 chars\), entropy 4.26 │
│       │          │       │ bits per character\).                             │
│skip   │ low      │ -     │ Action reference in job 'build' is not pinned to a│
│       │          │       │ commit SHA, so a moved tag changes what runs.     │
│skip   │ low      │ -     │ Container 'api' has no resource limits.           │
│create │ critical │ -     │ [CRITICAL] Hard-coded credential: private key     │
│       │          │       │ (masked preview --****** (313 chars), entropy 5.97│
│       │          │       │ bits per character).                              │
│create │ critical │ -     │ [CRITICAL] Data is deserialised with a loader that│
│       │          │       │ can construct arbitrary objects.                  │
│create │ critical │ -     │ [CRITICAL] Data from the request body reaches a   │
│       │          │       │ shell command (subprocess.run)                    │
│create │ critical │ -     │ [CRITICAL] Hard-coded credential: AWS secret key  │
│       │          │       │ (masked preview wJ****** (40 chars), entropy 4.66 │
│       │          │       │ bits per character).                              │
│create │ critical │ -     │ [CRITICAL] Vulnerable dependency: PyYAML 5.3      │
│       │          │       │ (CVE-2020-14343)                                  │
│create │ critical │ -     │ [CRITICAL] A pull_request_target workflow checks  │
│       │          │       │ out the pull request head, running untrusted code │
│       │          │       │ with repository secrets and a write token.        │
│create │ critical │ -     │ [CRITICAL] Hard-coded credential: Razorpay key    │
│       │          │       │ secret (masked preview ab****** (24 chars),       │
│       │          │       │ entropy 4.58 bits per character).                 │
│create │ critical │ -     │ [CRITICAL] Hard-coded credential: Razorpay key    │
│       │          │       │ secret (masked preview ab****** (24 chars),       │
│       │          │       │ entropy 4.58 bits per character).                 │
│create │ critical │ -     │ [CRITICAL] Hard-coded credential: connection      │
│       │          │       │ string (masked preview po****** (51 chars),       │
│       │          │       │ entropy 4.91 bits per character).                 │
│create │ critical │ -     │ [CRITICAL] Container 'api' is privileged.         │
│create │ critical │ -     │ [CRITICAL] Data from a request parameter reaches  │
│       │          │       │ an SQL query (cur.execute)                        │
│create │ high     │ -     │ [HIGH] Vulnerable dependency: lodash 4.17.15      │
│       │          │       │ (CVE-2021-23337, CVE-2020-8203, CVE-2020-28500)   │
│create │ high     │ -     │ [HIGH] Data from a request parameter reaches a    │
│       │          │       │ file path (fs.createReadStream)                   │
│create │ high     │ -     │ [HIGH] Pod mounts a hostPath volume, exposing the │
│       │          │       │ node filesystem.                                  │
│create │ high     │ -     │ [HIGH] An account-scoped route has no             │
│       │          │       │ authentication or authorisation check.            │
│create │ high     │ -     │ [HIGH] Vulnerable dependency: jsonwebtoken 8.5.1  │
│       │          │       │ (CVE-2022-23529)                                  │
│create │ high     │ -     │ [HIGH] Service 'api' sets KB_ADMIN_PASSWORD to a  │
│       │          │       │ literal in the compose file; use an env file or   │
│       │          │       │ secret store.                                     │
│create │ high     │ -     │ [HIGH] Vulnerable dependency: Flask 2.2.3         │
│       │          │       │ (CVE-2023-30861)                                  │
│create │ high     │ -     │ [HIGH] A record is fetched by an identifier from  │
│       │          │       │ the caller with no ownership check.               │
│create │ high     │ -     │ [HIGH] A run step in job 'build' interpolates     │
│       │          │       │ attacker-controlled event data into a shell       │
│       │          │       │ script; pass it through an environment variable   │
│       │          │       │ instead.                                          │
│create │ high     │ -     │ [HIGH] Service 'api' mounts the Docker socket,    │
│       │          │       │ which is root on the host.                        │
│create │ high     │ -     │ [HIGH] Hard-coded credential: AWS access key      │
│       │          │       │ (masked preview AK****** (20 chars), entropy 3.68 │
│       │          │       │ bits per character).                              │
│create │ high     │ -     │ [HIGH] A block cipher is given a fixed            │
│       │          │       │ initialisation vector instead of a random one.    │
│create │ high     │ -     │ [HIGH] Pod shares the host network namespace.     │
│create │ high     │ -     │ [HIGH] Vulnerable dependency: axios 0.21.0        │
│       │          │       │ (CVE-2021-3749, CVE-2020-28168)                   │
│create │ high     │ -     │ [HIGH] A password is hashed with an algorithm that│
│       │          │       │ is broken or far too fast.                        │
│create │ high     │ -     │ [HIGH] Data from a request parameter reaches an   │
│       │          │       │ outbound request (fetch)                          │
│create │ high     │ -     │ [HIGH] Data from a request parameter reaches a    │
│       │          │       │ file path (fs.createReadStream)                   │
│create │ high     │ -     │ [HIGH] A deprecated protocol version (SSLv2/3, TLS│
│       │          │       │ 1.0 or 1.1) is allowed.                           │
│create │ high     │ -     │ [HIGH] Vulnerable dependency: Jinja2 2.10         │
│       │          │       │ (CVE-2019-10906, CVE-2020-28493, CVE-2024-22195)  │
│create │ high     │ -     │ [HIGH] Vulnerable dependency: requests 2.19.1     │
│       │          │       │ (CVE-2018-18074, CVE-2023-32681)                  │
│create │ high     │ -     │ [HIGH] Database 'ledger' is publicly accessible.  │
│create │ high     │ -     │ [HIGH] ENV KB_DB_PASSWORD bakes a credential into │
│       │          │       │ the image layers; use a build secret or runtime   │
│       │          │       │ injection.                                        │
│create │ high     │ -     │ [HIGH] S3 bucket 'statements' uses a public ACL.  │
│create │ high     │ -     │ [HIGH] TLS certificate verification is disabled,  │
│       │          │       │ enabling man-in-the-middle attacks.               │
│create │ high     │ -     │ [HIGH] Security group 'admin' allows ingress from │
│       │          │       │ the whole internet on an administrative or        │
│       │          │       │ database port.                                    │
│create │ high     │ -     │ [HIGH] Service 'api' runs privileged, giving it   │
│       │          │       │ nearly full host access.                          │
│create │ medium   │ -     │ [MEDIUM] Pod security context runs as UID 0.      │
│create │ medium   │ -     │ [MEDIUM] Vulnerable dependency: express 4.16.0    │
│       │          │       │ (CVE-2024-29041, CVE-2024-43796)                  │
│create │ medium   │ -     │ [MEDIUM] Hard-coded credential (masked preview    │
│       │          │       │ ad****** (12 chars), entropy 3.08 bits per        │
│       │          │       │ character).                                       │
│create │ medium   │ -     │ [MEDIUM] ADD fetches a remote URL with no         │
│       │          │       │ integrity check; use COPY plus a verified         │
│       │          │       │ download.                                         │
│create │ medium   │ -     │ [MEDIUM] Data from a request parameter reaches    │
│       │          │       │ HTML output (res.send)                            │
│create │ medium   │ -     │ [MEDIUM] Hard-coded credential (masked preview    │
│       │          │       │ hu****** (14 chars), entropy 2.81 bits per        │
│       │          │       │ character).                                       │
│create │ medium   │ -     │ [MEDIUM] CORS allows every origin ('*'); any      │
│       │          │       │ website can call this API from a user's browser.  │
│create │ medium   │ -     │ [MEDIUM] Handler takes an object id from the path:│
│       │          │       │ worth checking the caller owns it                 │
│create │ medium   │ -     │ [MEDIUM] The container runs as root (no non-root  │
│       │          │       │ USER in the final stage).                         │
│create │ medium   │ -     │ [MEDIUM] Database 'ledger' storage is not         │
│       │          │       │ encrypted.                                        │
│create │ medium   │ -     │ [MEDIUM] RUN pipes a download straight into a     │
│       │          │       │ shell without integrity verification.             │
│create │ medium   │ -     │ [MEDIUM] Service 'api' shares the host network    │
│       │          │       │ namespace.                                        │
│create │ medium   │ -     │ [MEDIUM] Handler takes an object id from the path:│
│       │          │       │ worth checking the caller owns it                 │
│skip   │ medium   │ -     │ [MEDIUM] Data from a request parameter reaches    │
│       │          │       │ HTML output (res.send)                            │
│skip   │ medium   │ -     │ [MEDIUM] The workflow grants write-all permissions│
│       │          │       │ to the token.                                     │
│skip   │ medium   │ -     │ [MEDIUM] Debug mode is enabled; it exposes stack  │
│       │          │       │ traces and interactive consoles in production.    │
└───────┴──────────┴───────┴───────────────────────────────────────────────────┘
content-creating requests a real run would make: 50
first issue body:
<!-- codekavach-fingerprint: ckfp1:0e642beba10d7ce23785220b3d35da4d -->
### Summary
Hard-coded credential: private key \(masked preview --\*\*\*\*\*\* \(313 
chars\), entropy 5.97 bits per character\).

### Location
`services/api/config.py` lines 20 to 25

### Evidence
      18 | RAZORPAY_KEY_SECRET = "<SECRET:[REDACTED]"
      19 | JWT_SIGNING_SECRET = "<SECRET:[REDACTED]"
      20 | SIGNING_KEY_PEM = """<SECRET:[REDACTED]
      21 | 
      22 | 
      23 | 
      24 | 
      25 | """

### Impact
CVSS v4.0 9.3 \(CVSS-B\); OWASP impact high

### Remediation
Remove the credential from source code and version history, rotate it 
immediately, and load secrets at run time from a secrets manager or the 
environment. Add secret scanning to the pre-commit hooks and CI so a new secret 
is caught before it is pushed.

### Standards
CWE-798 - CWE-321 - OWASP A07:2021 - OWASP A02:2021

### References
- https://cwe.mitre.org/data/definitions/798.html
- https://cwe.mitre.org/data/definitions/321.html
- 
https://cheatsheetseries.owasp.org/cheatsheets/Secrets\_Management\_Cheat\_Sheet
.html
- 
https://owasp.org/Top10/A07\_2021-Identification\_and\_Authentication\_Failures/

### Provenance
CodeKavach scan `scan_01MAJFQFDAJ73KG007MVNSQF4P` - rule 
`secret.private_key_block` - codekavach-secrets (confidence high). Findings are 
reported, not fixed; this issue does not change code.

<!-- codekavach-content: ef806666cdd6b235 -->
note: integrations.github.enabled is false: GitHub was not read
note: nothing is selected to send: this previews --issues
note: offline: existing issues were not read, so each one counts as new
  proves: findings reach the client's tracker without code leaving, and dry-run changes nothing

== Step 12: Leakage: what could a curious provider learn? ==
Beyond verbatim terms: attack the payloads of the scan above and measure.
$ codekavach eval leakage --scan latest
scan scan_01MAJFQFDAJ73KG007MVNSQF4P
payloads 14, zero-leak gate passed
┌──────┬──────┬────────┬────────┬────────┬────────┬─────────┬────────┬─────────┐
│      │      │        │        │        │        │         │ Privac │         │
│      │      │ Canary │ Identi │        │ Covera │ Linkabl │ y      │         │
│Level │ Sent │ hits   │ fiers  │ Sector │ ge     │ e       │ score  │ F1      │
├──────┼──────┼────────┼────────┼────────┼────────┼─────────┼────────┼─────────┤
│L3    │ 14   │ 0      │ 0.300  │ not    │ 0.103  │ 0.286   │ not    │ not     │
│      │      │        │        │ measur │        │         │ measur │ measured│
│      │      │        │        │ ed     │        │         │ ed     │         │
└──────┴──────┴────────┴────────┴────────┴────────┴─────────┴────────┴─────────┘
L3: no score, inference: a scanned project has no labelled ground truth
  proves: privacy is measured, not asserted

== Done: 12 ok, 0 skipped (not in this build), 0 failed ==
  files: /tmp/codekavach-demo
```
