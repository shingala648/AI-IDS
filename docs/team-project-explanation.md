# AI-IDS — Team Explanation Notes

## 1. Project ka naam

**Project name:** AI-IDS  
**Working concept/name:** CYBER REWIND  
**Full idea:** AI-based Cloud Incident Detection, Reconstruction and Counterfactual Analysis System

---

## 2. One-line explanation

> AI-IDS cloud security logs ko analyze karke batayega ki incident mein kya hua, kis order mein hua, kaunse identities aur resources involved the, attack path kya tha, aur kaunsa security control attack ko rok sakta tha.

---

## 3. Team ko problem kaise explain karni hai?

Cloud attack ke events ek hi jagah nahi milte. Alag-alag services ke logs mein fragmented hote hain, jaise:

- AWS CloudTrail
- IAM logs
- S3 access logs
- CloudWatch logs
- VPC Flow Logs
- Future mein Azure Activity Logs aur GCP audit logs

Analyst ko manually ye questions answer karne padte hain:

1. Sabse pehla suspicious event kya tha?
2. Kya same identity ne multiple resources access kiye?
3. Kya kisi user ne privileged role assume kiya?
4. Attack ka actual sequence kya tha?
5. Kaunse resources affect hue?
6. Kya data access hua ya sirf attempt hua?
7. Agar MFA ya koi policy enabled hoti, to kya attack ruk sakta tha?

**AI-IDS in questions ko automatically answer karne ki koshish karega.**

---

## 4. Existing tools se difference

Existing tools generally:

- Alerts generate karte hain
- Logs search karne dete hain
- Compliance check karte hain
- Single cloud ya single product ke andar correlation karte hain

AI-IDS ka focus hoga:

- Fragmented logs ko ek incident mein correlate karna
- Events ko timeline mein reconstruct karna
- Identity aur resource ka attack graph banana
- Har finding ke saath evidence dikhana
- Defensive controls ka "what-if" simulation karna

**Important:** Hum yeh claim nahi karenge ki market mein koi similar feature bilkul nahi hai. Literature aur competitor review ke baad hi novelty claim finalize hoga.

---

## 5. AI-IDS ka main workflow

```text
Cloud/Synthetic Logs
        ↓
Collector
        ↓
Normalizer
        ↓
Event Store
        ↓
AI-1: Detection + Correlation + Reconstruction
        ↓
Timeline + Evidence + Attack Graph
        ↓
Counterfactual Simulator
        ↓
AI-2: Explainable Forensic Report
        ↓
Dashboard
```

---

## 6. System ke do AI modules

### AI-1: Technical Analysis AI

AI-1 ka kaam:

- Suspicious events identify karna
- Related events ko correlate karna
- Out-of-order logs ko correct timeline mein arrange karna
- Evidence score calculate karna
- Identity/resource attack graph banana
- Attack path extract karna
- Defensive control apply karke reconstruction re-run karna

AI-1 ka answer:

> “Technically logs mein kya hua aur attack path kya tha?”

### AI-2: Forensic Explanation AI

AI-2 ka kaam:

- AI-1 ke structured findings ko readable report mein convert karna
- Confirmed facts aur hypotheses ko separate karna
- Event IDs ke saath evidence citations dena
- Incident ka impact explain karna
- Counterfactual result samjhana
- Evidence-based recommendations dena

AI-2 ka answer:

> “Is incident ka human-readable meaning kya hai aur analyst ko kya action lena chahiye?”

### Dono AI ki boundary

```text
AI-1 = Facts, correlation, timeline, graph, scores
AI-2 = Explanation, report, recommendations
```

AI-2 ko unsupported facts invent nahi karne honge. Har important claim AI-1 ke evidence se linked hoga.

---

## 7. MVP mein hum kya build karenge?

Full cross-cloud platform pehle version mein nahi banayenge. Scope limited rakhenge:

### Initial data source

- AWS CloudTrail-style synthetic events
- Real AWS credentials ki zaroorat nahi
- Real attack run nahi karna

### Initial attack scenario

```text
Compromised IAM user
        ↓
Resource reconnaissance
        ↓
Privileged role AssumeRole
        ↓
Sensitive S3 object access
```

### Initial controls

- MFA required
- Restricted role trust policy
- Sensitive S3 bucket deny policy

### MVP ka expected output

System ko:

1. Suspicious login detect karna chahiye.
2. Discovery events identify karne chahiye.
3. `AssumeRole` event ko privilege escalation chain se connect karna chahiye.
4. Sensitive S3 access identify karna chahiye.
5. Events ko correct order mein dikhana chahiye.
6. `user → role → bucket` attack path banana chahiye.
7. Evidence score aur event citations dikhane chahiye.
8. MFA enable karne ke baad blocked path dikhana chahiye.
9. Confirmed facts aur hypotheses alag report karni chahiye.

---

## 8. Synthetic attack scenario kya hota hai?

Synthetic scenario ka matlab hai realistic-looking security logs ko controlled way mein generate karna, jahan humein pehle se pata hota hai ki actual attack sequence kya thi.

Har scenario mein chaar cheezein hongi:

1. Attack narrative
2. Generated CloudTrail-style events
3. Ground-truth labels aur expected sequence
4. Expected counterfactual outcome

Example event sequence:

```text
09:01:00  ConsoleLogin   unfamiliar IP          Success
09:01:04  ListBuckets    account discovery      Success
09:01:09  AssumeRole     BackupAdminRole        Success
09:01:15  GetObject      sensitive bucket       Success
```

Synthetic dataset mein normal benign events bhi honge, taaki system ko sirf attack events dekar test na kiya jaye.

---

## 9. Dataset mein kya include hoga?

```text
data/
├── scenarios/
│   └── role_abuse_001.yaml
├── generated/
│   ├── role_abuse_001_events.jsonl
│   └── role_abuse_001_ground_truth.json
└── variants/
    ├── shuffled/
    ├── duplicated/
    └── missing_events/
```

Events mein important fields:

- `event_id`
- `event_time`
- `event_name`
- `event_source`
- `actor`
- `resource`
- `source_ip`
- `region`
- `result`
- `scenario_id`
- Ground-truth fields, sirf evaluation ke liye

Production-style reconstruction ke samay ground-truth labels AI ko nahi diye jayenge.

---

## 10. Proposed architecture

### Collector layer

- CloudTrail-style JSON ya JSONL input read karega
- Future mein AWS/Azure/GCP collectors add ho sakte hain

### Normalizer

Different log formats ko common event schema mein convert karega.

Common fields:

```text
actor, action, resource, timestamp, source, region, source_ip, result
```

### Event store

- PostgreSQL mein events, incidents, edges aur controls store honge
- Initial prototype mein JSON files bhi use ki ja sakti hain

### Correlation engine

- Identity match
- Time proximity
- Source IP match
- Resource relation
- Event sequence
- Session relationship

### Reconstruction engine

- Timeline build karega
- Graph create karega
- Evidence scores calculate karega
- Attack paths extract karega

### Counterfactual simulator

- Control toggle karega
- Events/path ko re-run karega
- Before vs after difference calculate karega

### API and dashboard

- FastAPI backend
- React frontend
- Timeline view
- Attack graph view
- Evidence details
- Counterfactual comparison
- Forensic report

---

## 11. Recommended technology stack

- Python
- FastAPI
- PostgreSQL
- NetworkX
- scikit-learn, optional initially
- React + Vite
- Recharts ya suitable graph visualization library
- Docker Compose
- JSON/JSONL synthetic dataset

Initial version mein expensive cloud services aur paid AI APIs avoid karenge.

---

## 12. Team work distribution

### Member 1: Cloud, data and collection

Responsibilities:

- Synthetic event generator
- CloudTrail-style schema
- Normalizer
- Future AWS collector
- Docker/environment setup
- Deployment and configuration

### Member 2: AI/ML and reconstruction

Responsibilities:

- Suspicious event rules
- Event correlation
- Evidence scoring
- Timeline reconstruction
- NetworkX graph
- Attack path extraction
- Counterfactual logic
- Evaluation metrics

### Member 3: Backend, database and frontend

Responsibilities:

- PostgreSQL schema
- FastAPI endpoints
- React dashboard
- Timeline UI
- Graph UI
- Evidence display
- Report integration
- End-to-end integration

### Shared work

Sabhi members contribute karenge:

- Literature review
- Ground-truth design
- Testing
- Evaluation
- Documentation
- Final paper and presentation

---

## 13. Evaluation kaise karenge?

### Detection metrics

- Precision
- Recall
- F1-score
- False-positive rate

### Correlation metrics

- Correct event-pair precision/recall
- Same-incident linking accuracy

### Timeline metrics

- Pairwise ordering accuracy
- Correct first suspicious event
- Missing/out-of-order event tolerance

### Attack-path metrics

- Correct identities
- Correct resources
- Correct edges
- Path precision/recall

### Evidence metrics

- True attack events ko higher score mila ya nahi
- Benign events ko false high score kitni baar mila
- Evidence citation correctness

### Counterfactual metrics

- Expected control ne attack step block kiya ya nahi
- Attack path expected amount se reduce hua ya nahi
- Unrelated control se incorrect changes hue ya nahi

### Report metrics

- Confirmed facts ki correctness
- Hypothesis separation
- Unsupported claim rate
- Evidence citation accuracy
- Human readability

---

## 14. Demo mein kya dikhayenge?

1. Synthetic log file upload ya load karna.
2. Dashboard par normal aur suspicious events dikhana.
3. AI-1 ka reconstructed timeline dikhana.
4. `IAM user → privileged role → S3 bucket` graph dikhana.
5. Har edge ke saath evidence event IDs dikhana.
6. AI-2 ka forensic report open karna.
7. MFA control enable karna.
8. Reconstruction dobara run karna.
9. Before/after attack paths compare karna.
10. Dikhana ki `AssumeRole` block hone ke baad sensitive bucket tak path disappear ho gaya.

---

## 15. Project ki originality ko kaise explain karna hai?

Team ko overclaim nahi karna chahiye. Correct explanation:

> Hum ek research prototype propose kar rahe hain jo evidence-weighted cloud incident reconstruction ko counterfactual security-control simulation ke saath combine karta hai. Is contribution ki novelty literature aur competitor review ke baad validate ki jayegi.

Strong research direction:

- **CIR:** Counterfactual Incident Reconstruction
- **EWAR:** Evidence-Weighted Attack Reconstruction

Proposed position:

```text
CIR = Primary contribution
EWAR = Evidence and reconstruction layer
```

---

## 16. Scope limitation

Four months aur three members ke liye full AWS + Azure + GCP system banana unrealistic hoga.

Isliye final scope:

### Must-have

- AWS CloudTrail-style synthetic data
- One complete attack scenario
- Event correlation
- Timeline reconstruction
- Evidence scoring
- Attack graph
- Counterfactual control simulation
- Basic dashboard
- Evaluation results

### Should-have

- Multiple attack scenarios
- Rule-based forensic report
- AWS CloudTrail collector
- Simple anomaly detection

### Optional

- Azure/GCP collectors
- Real-time ingestion
- LLM-based investigator
- Advanced deep learning
- Neo4j migration
- Multi-cloud deployment

---

## 17. Important risks and solutions

| Risk | Solution |
|---|---|
| Scope bahut large ho jana | AWS + synthetic data ko MVP boundary rakho |
| Ground truth na milna | Controlled synthetic scenarios use karo |
| ML model ke liye data kam hona | Rule-based baseline se start karo |
| LLM hallucination | Evidence citations aur structured output enforce karo |
| Timeline accuracy measure karna difficult | Injected attack sequence ko ground truth define karo |
| Logs incomplete hona | Missing, duplicate aur shuffled variants test karo |
| Paid services ka cost | Local Docker aur template-based reports use karo |
| Graph unnecessarily complex hona | Pehle NetworkX, Neo4j baad mein only if needed |

---

## 18. Four-month plan

### Month 1

- Literature and competitor review
- Research gap finalize
- Canonical event schema
- Synthetic scenario definition
- Event generator
- Docker and database setup

### Month 2

- Correlation engine
- Evidence scoring
- Timeline reconstruction
- NetworkX attack graph
- Initial evaluation dataset

### Month 3

- FastAPI backend
- React dashboard
- Counterfactual simulator
- Rule-based forensic report
- End-to-end integration

### Month 4

- Multiple scenario testing
- Evaluation metrics
- Error analysis
- Documentation
- Final demo and research paper

---

## 19. Team meeting mein bolne ke liye short presentation

### Opening

> Hamara project AI-IDS hai. Iska goal cloud security logs ko automatically reconstruct karke complete incident story banana hai. Hum sirf alert generate nahi karenge; hum batayenge ki attack kis identity se start hua, kis sequence mein aage badha, kaunse resources touch hue, aur kaunsa security control us attack ko rok sakta tha.

### Technical explanation

> System mein do AI modules honge. AI-1 technical analysis karega: detection, correlation, timeline, evidence scoring aur attack graph. AI-2 forensic investigator ki tarah AI-1 ke result ko readable report mein convert karega, jisme confirmed evidence aur hypotheses clearly separate hongi.

### MVP explanation

> Pehle hum ek synthetic AWS scenario implement karenge: compromised IAM user resource discovery karega, privileged role assume karega aur sensitive S3 object access karega. Phir MFA ya bucket policy enable karke dekhenge ki reconstructed attack path kaunsa part lose karta hai.

### Research explanation

> Hamari proposed research direction Counterfactual Incident Reconstruction hai, jisme same reconstructed incident ko different defensive controls ke saath re-run karke prevention effect measure kiya jayega. Evidence-Weighted Attack Reconstruction is analysis ko explainable banayega.

### Closing

> Pehle deterministic aur explainable MVP banega. ML aur LLM features optional enhancement honge. Isse project manageable, measurable aur four-month timeline ke andar feasible rahega.

---

## 20. Team se confirm karne wale questions

1. Kya project ka official naam **AI-IDS** rahega aur CYBER REWIND working title hoga?
2. Kya hum AWS CloudTrail + synthetic data ko first milestone ke liye approve kar rahe hain?
3. Pehla attack scenario IAM role abuse hi rakhen?
4. Kya AI-1 ka first version rule-based rakhen aur baad mein ML add karein?
5. Kya AI-2 ka first version template-based report generator ho?
6. Dashboard mein timeline aur attack graph ko must-have rakhen?
7. Kya Azure/GCP collectors ko optional future work mein mention karein?
8. Team members ke roles upar diye gaye distribution ke according assign karein?

---

## Final one-line summary

> **AI-IDS ek explainable cloud incident reconstruction system hai jo fragmented logs se attack timeline aur graph banata hai, evidence ke basis par findings deta hai, aur defensive controls ke “what-if” effect ko measure karta hai.**
