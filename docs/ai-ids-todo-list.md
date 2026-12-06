**AI-IDS To-Do Lists**  
**Part A: Sirf AI-1 (Detection AI) ke liye To-Do List**  
**AI-1 ka role:** cloud security events ko analyze karke suspicious/attack activity detect karna.  
*Is list mein AI-2 forensic report aur dashboard ka complete kaam include nahi hai.*  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANklEQVR4nO3OMQ2AABAAsSPBCj7fFRYQwYwEZiywEZJWQZeZ2ao9AAD+4lyruzq+ngAA8Nr1AMTJBeJDClAyAAAAAElFTkSuQmCC)  
**A1. Detection AI ka objective finalize karo**  
- Decide karo ki AI-1 kya detect karega.  
- Initial detection categories finalize karo:  
  - Suspicious login  
  - Cloud resource discovery  
  - Privileged AssumeRole  
  - IAM privilege escalation  
  - Sensitive S3 access  
  - Access-key creation  
  - CloudTrail/logging tampering  
  - Repeated failed API calls  
- Output labels finalize karo:  
  - benign  
  - suspicious  
  - attack  
- Decide karo ki AI event-level aur sequence-level dono detection karega.  
**Done condition**  
Ek document mein clearly likha ho:  
Input: normalized cloud events  
 Output: label, attack type, confidence, evidence event IDs  
   
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANUlEQVR4nO3OQQmAABRAsSd4NIGJjPWxpgGsYQVvImwJtszMXp0BAPAX91pt1fH1BACA164HhZwEOFrXVOsAAAAASUVORK5CYII=)  
   
   
**A2. Detection dataset design karo**  
- Canonical event fields finalize karo:  
  - event_id  
  - event_time  
  - event_source  
  - event_name  
  - actor_id  
  - actor_type  
  - session_id  
  - source_ip  
  - region  
  - target_resource  
  - result  
  - scenario_id  
- Labels define karo:  
  - Event-level label  
  - Attack type  
  - Incident ID  
  - Attack step  
- Primary dataset ke liye synthetic CloudTrail-style format choose karo.  
- Benign events define karo.  
- Attack events define karo.  
- Ground-truth format define karo.  
- Public log samples ko optional validation ke liye list karo.  
**Minimum event example**  
{  
   "event_id": "evt-0017",  
   "event_time": "2026-01-15T09:01:09Z",  
   "event_source": "sts.amazonaws.com",  
   "event_name": "AssumeRole",  
   "actor_id": "analyst-user",  
   "target_resource": "BackupAdminRole",  
   "source_ip": "203.0.113.20",  
   "result": "Success",  
   "label": "attack",  
   "attack_type": "privilege_escalation",  
   "incident_id": "inc-001"  
 }  
   
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANUlEQVR4nO3OMQ2AABAAsSNhZscZXlheJwqQgQU2QtIq6DIze3UGAMBf3Gu1VcfXEwAAXrseop8EQrmJduIAAAAASUVORK5CYII=)  
   
**A3. Synthetic data generator banao**  
- Scenario definition format choose karo: YAML ya JSON.  
- Python event generator likho.  
- Benign activity generator likho.  
- Attack activity generator likho.  
- Multiple users, roles, resources aur IPs add karo.  
- CloudTrail-style timestamps generate karo.  
- Successful aur failed actions dono generate karo.  
- Ground-truth file automatically generate karo.  
- Events ko JSONL format mein save karo.  
- Reproducible output ke liye random seed add karo.  
**First scenario**  
Compromised IAM user  
 → Discovery  
 → AssumeRole  
 → Sensitive S3 access  
   
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANElEQVR4nO3OQQmAABRAsSdYxKY/jMFMIZ7ECt5E2BJsmZmt2gMA4C+Otbqr8+sJAACvXQ85QgYXd/O+eQAAAABJRU5ErkJggg==)  
**A4. Dataset variants banao**  
- Clean ordered version banao.  
- Shuffled/out-of-order version banao.  
- Duplicate events version banao.  
- Missing event version banao.  
- Delayed timestamp version banao.  
- Failed-action version banao.  
- High-noise benign version banao.  
- Different users/IPs/resources ke variations banao.  
**Done condition**  
AI-1 ko sirf ek perfect attack sequence par nahi, balki noisy aur incomplete data par bhi test kiya ja sake.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANUlEQVR4nO3OMQ2AABAAsSNhwgJuUPYDMpnRgQU2QtIq6DIze3UGAMBf3Gu1VcfXEwAAXrseaHEEM+cJoFcAAAAASUVORK5CYII=)  
   
   
   
**A5. Data preprocessing aur feature engineering**  
- JSONL events load karne ka code banao.  
- Invalid events validate karo.  
- Missing fields handle karo.  
- Timestamp ko standard UTC format mein convert karo.  
- Categorical fields encode karo.  
- Event names ko feature mein convert karo.  
- Actor/resource relationships create karo.  
- Source IP aur region features create karo.  
- Time-gap features create karo.  
- Same-session features create karo.  
- Previous/next event sequence features create karo.  
- Data leakage check karo.  
*label* *, * *attack_step* *, aur * *ground_truth_order* * ko model input mein include nahi karna hai. Ye sirf evaluation ke liye honge.*  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANklEQVR4nO3OMQ2AABAAsSNBCUpfDq4wwIAABiywEZJWQZeZ2ao9AAD+4liruzq/ngAA8Nr1ABweBgdur/QFAAAAAElFTkSuQmCC)  
**A6. Rule-based baseline banao**  
ML se pehle explainable rules implement karo:  
- Unusual source IP rule.  
- Privileged role assumption rule.  
- Sensitive resource access rule.  
- Discovery burst rule.  
- Repeated AccessDenied rule.  
- Logging disable rule.  
- Access-key creation rule.  
- Suspicious event sequence rule.  
- Risk score calculate karo.  
- Rule ke saath reason store karo.  
Example:  
If unusual login  
 + discovery event  
 + privileged AssumeRole within time window  
 = high-risk sequence  
   
**Done condition**  
Rules bina ML ke attack scenario detect kar saken aur har alert ka reason explain ho.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANklEQVR4nO3OQQmAABRAsScYxpg/h5VMYARvRrCCNxG2BFtmZquOAAD4i3Ot7mr/egIAwGvXA224BcUMk6pDAAAAAElFTkSuQmCC)  
**A7. Detection AI ka first model banao**  
- Decide karo ki first version rules-only rahega ya rules + ML.  
- Agar ML use karna hai toh simple model se start karo:  
  - Logistic Regression  
  - Random Forest  
  - Isolation Forest for anomaly detection  
- Training dataset prepare karo.  
- Validation dataset prepare karo.  
- Test dataset prepare karo.  
- Scenario-level split use karo, random event-level split nahi.  
- Model train karo.  
- Model save/load functionality banao.  
- Confidence score generate karo.  
- False positives inspect karo.  
- False negatives inspect karo.  
**Recommended first approach**  
Rule-based baseline first  
 → simple ML comparison  
 → sequence model only if needed  
   
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANElEQVR4nO3OQQmAABRAsad4EjtY9fewnUms4E2ELcGWmTmrKwAA/uLeqrU6vp4AAPDa/gDzWAM6QQXRdAAAAABJRU5ErkJggg==)  
**A8. Event correlation implement karo**  
- Same actor correlation.  
- Same session correlation.  
- Same source IP correlation.  
- Same resource correlation.  
- Time-window correlation.  
- Role-assumption parent-child correlation.  
- Related service/action correlation.  
- Correlation score calculate karo.  
- Related event IDs preserve karo.  
- Same incident ke events ko incident ID do.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANUlEQVR4nO3OQQmAABRAsSd4NIGhrOTvaQBrWMGbCFuCLTOzV2cAAPzFvVZbdXw9AQDgtesBhYQEO+64Y8AAAAAASUVORK5CYII=)  
   
   
**A9. Detection output schema banao**  
AI-1 ka output structured JSON hona chahiye:  
{  
   "incident_id": "inc-001",  
   "risk_level": "high",  
   "detected_events": [  
     {  
       "event_id": "evt-0017",  
       "label": "attack",  
       "attack_type": "privilege_escalation",  
       "confidence": 0.94,  
       "reasons": [  
         "Privileged role assumption",  
         "Same source IP as suspicious login"  
       ]  
     }  
   ],  
   "correlated_event_ids": ["evt-0012", "evt-0015", "evt-0017"],  
   "next_step": "timeline_reconstruction"  
 }  
   
- Output JSON schema define karo.  
- Confidence range 0.0 to 1.0 rakho.  
- Event IDs preserve karo.  
- Detection reasons preserve karo.  
- Unsupported claim output mein mat rakho.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANUlEQVR4nO3OMQ2AUBBAsUfyNTCi9VwgEA3sWGAjJK2CbjNzVGcAAPzFtapV7V9PAAB47X4AEW4ELQDBN+AAAAAASUVORK5CYII=)  
**A10. Detection AI evaluate karo**  
**Classification metrics**  
- Precision calculate karo.  
- Recall calculate karo.  
- F1-score calculate karo.  
- False-positive rate calculate karo.  
- Confusion matrix banao.  
**Sequence metrics**  
- Attack sequence detection accuracy.  
- Event-pair correlation precision/recall.  
- First suspicious event accuracy.  
- Incident grouping accuracy.  
**Robustness testing**  
- Shuffled logs par test.  
- Missing logs par test.  
- Duplicate logs par test.  
- Benign noise ke saath test.  
- Failed events ke saath test.  
- New actor/resource names par test.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANklEQVR4nO3OMQ2AABAAsSNBCkLfFR7wwIgHRiywEZJWQZeZ2ao9AAD+4lyruzq+ngAA8Nr1AOIEBeX8aGZPAAAAAElFTkSuQmCC)  
**A11. Detection AI documentation**  
- Detection categories document karo.  
- Dataset generation document karo.  
- Feature list document karo.  
- Rules document karo.  
- Model selection ka reason likho.  
- Evaluation results table banao.  
- False-positive examples document karo.  
- Limitations document karo.  
- Reproducibility instructions likho.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAAM0lEQVR4nO3OUQmAABBAsaeI2MKqV8RyJrGCfyJsCbbMzFldAQDwF/dWrdXx9QQAgNf2B/NkAzRb7P0YAAAAAElFTkSuQmCC)  
**Part B: Pure AI-IDS Project ki To-Do List**  
**Full project mein AI-1 detection, AI-2 explanation, backend, frontend, storage, simulation aur evaluation sab include honge.**  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANElEQVR4nO3OQQmAUBBAwSfIb+HdmNvAkgaxgjcRZhLMNjNHdQUAwF/ce7Wq8+sJAACvrQctewNKtdojwQAAAABJRU5ErkJggg==)  
**B1. Project planning and research**  
- Official project name finalize karo: AI-IDS.  
- CYBER REWIND ko working concept/title ke roop mein define karo.  
- Problem statement finalize karo.  
- Research questions define karo.  
- Literature review karo.  
- Competitor comparison table banao.  
- Novelty claim verify karo.  
- EWAR aur CIR roles finalize karo.  
- MVP scope freeze karo.  
- Out-of-scope features list karo.  
- Team roles assign karo.  
- GitHub repository banao.  
- Branching strategy define karo.  
- Issue board/milestones banao.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANklEQVR4nO3OQQmAABRAsSfYxZo/khWsYQLPJrCCNxG2BFtmZquOAAD4i3Ot7mr/egIAwGvXA4qjBdKlX6OKAAAAAElFTkSuQmCC)  
**B2. Repository and development setup**  
- Project folder structure banao.  
- Python environment configure karo.  
- Dependency file banao.  
- Frontend Vite project setup karo.  
- FastAPI project setup karo.  
- PostgreSQL setup karo.  
- Docker Compose setup karo.  
- Environment variable template .env.example banao.  
- .gitignore configure karo.  
- Pre-commit/linting setup karo.  
- Basic README banao.  
- Test command define karo.  
- CI pipeline optional setup karo.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAAM0lEQVR4nO3OUQmAABBAsaeI2MKqV8RyJrGCfyJsCbbMzFldAQDwF/dWrdXx9QQAgNf2B/NkAzRb7P0YAAAAAElFTkSuQmCC)  
**B3. Synthetic dataset and collectors**  
- Canonical event schema finalize karo.  
- First attack scenario define karo.  
- Benign activity define karo.  
- Synthetic event generator banao.  
- Ground-truth generator banao.  
- Dataset variants banao.  
- JSONL loader banao.  
- Initial CloudTrail collector/parser banao.  
- Public CloudTrail sample parser optional banao.  
- Data validation script banao.  
- Dataset README banao.  
- Sensitive credentials ko dataset mein include na karo.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANUlEQVR4nO3OQQmAABRAsSd49m4tA8nPaQJjWMGbCFuCLTOzV2cAAPzFvVZbdXw9AQDgtesBorcEPwOKyvQAAAAASUVORK5CYII=)  
**B4. Normalization layer**  
- Raw CloudTrail event parser banao.  
- Synthetic event parser banao.  
- Canonical event model implement karo.  
- Actor normalization karo.  
- Resource normalization karo.  
- Timestamp normalization karo.  
- Action/event-name mapping banao.  
- Source mapping banao.  
- Success/failure normalization karo.  
- Unknown fields preserve karo.  
- Schema validation add karo.  
- Normalizer tests likho.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANUlEQVR4nO3OMQ2AABAAsSNBCkLfE07YGfHAiAU2QtIq6DIzW7UHAMBfnGt1V8fXEwAAXrse4eQF6VhvmPsAAAAASUVORK5CYII=)  
**B5. Event storage and database**  
- Database schema design karo.  
- events table banao.  
- incidents table banao.  
- entities table banao.  
- edges table banao.  
- controls table banao.  
- reports table banao.  
- Evidence references store karo.  
- Ground-truth ko production output se separate rakho.  
- Database migration setup karo.  
- Seed data script banao.  
- Database tests likho.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANElEQVR4nO3OQQmAABRAsaeILbwZ9Fewo0Gs4E2ELcGWmTmqKwAA/uLeqr06v54AAPDa+gAthwNEfGhnhAAAAABJRU5ErkJggg==)  
**B6. AI-1: Detection, correlation and reconstruction**  
- Suspicious event rules implement karo.  
- Optional anomaly model implement karo.  
- Event correlation engine banao.  
- Incident grouping banao.  
- Evidence scoring implement karo.  
- Timeline reconstruction implement karo.  
- Out-of-order events handle karo.  
- Duplicate events handle karo.  
- Missing events ko mark karo.  
- NetworkX graph banao.  
- Identity/resource nodes add karo.  
- Event/action edges add karo.  
- Attack path extraction implement karo.  
- Structured AI-1 output save karo.  
- AI-1 unit tests aur evaluation tests likho.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANklEQVR4nO3OQQmAABRAsSfYxZo/khWsYQLPJrCCNxG2BFtmZquOAAD4i3Ot7mr/egIAwGvXA4qjBdKlX6OKAAAAAElFTkSuQmCC)  
**B7. Evidence model**  
- Evidence score formula define karo.  
- Temporal consistency factor add karo.  
- Identity match factor add karo.  
- Resource match factor add karo.  
- Source corroboration factor add karo.  
- Sequence consistency factor add karo.  
- Anomaly factor optional add karo.  
- Score ko explainable reasons ke saath store karo.  
- Confirmed event aur hypothesis ko separate schemas mein rakho.  
- Evidence event IDs preserve karo.  
- Evidence score evaluation karo.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANElEQVR4nO3OQQmAABRAsSdYxKY/jMFMIZ7ECt5E2BJsmZmt2gMA4C+Otbqr8+sJAACvXQ85QgYXd/O+eQAAAABJRU5ErkJggg==)  
**B8. Counterfactual simulator**  
- Controls ka schema define karo.  
- MFA control implement karo.  
- Restricted trust policy implement karo.  
- Sensitive S3 deny policy implement karo.  
- Region restriction optional implement karo.  
- Egress restriction optional implement karo.  
- Control toggle API banao.  
- Original reconstruction save karo.  
- Control apply karke reconstruction re-run karo.  
- Before/after results compare karo.  
- Blocked event identify karo.  
- Removed edges identify karo.  
- Path delta calculate karo.  
- Counterfactual result save karo.  
- Counterfactual tests likho.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANUlEQVR4nO3OQQmAABRAsSd4NIGhrOTvaQBrWMGbCFuCLTOzV2cAAPzFvVZbdXw9AQDgtesBhYQEO+64Y8AAAAAASUVORK5CYII=)  
**B9. AI-2: Explainable forensic investigator**  
**MVP version: template-based**  
- AI-1 output read karo.  
- Incident summary template banao.  
- Confirmed evidence section banao.  
- Hypotheses section banao.  
- Attack path explanation template banao.  
- Impact section banao.  
- Counterfactual explanation template banao.  
- Recommendations template banao.  
- Event citations add karo.  
- Unknown information ko clearly mark karo.  
**Optional LLM version**  
- LLM provider/local model decide karo.  
- Structured prompt banao.  
- AI-1 output ko only source of truth rakho.  
- JSON output enforce karo.  
- Citation validator banao.  
- Unsupported claim detector banao.  
- Template report se compare karo.  
- LLM cost aur privacy evaluate karo.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANElEQVR4nO3OMQ0AIAwAwZIgBKn1gjJsdGLBABMhuZt+/JaZIyJmAADwi9VP1NMNAABu1AaU4gUeBSGW2wAAAABJRU5ErkJggg==)  
**B10. FastAPI backend**  
- Health-check endpoint banao.  
- Event upload endpoint banao.  
- Event listing endpoint banao.  
- Incident listing endpoint banao.  
- Incident detail endpoint banao.  
- Timeline endpoint banao.  
- Attack graph endpoint banao.  
- Evidence detail endpoint banao.  
- Control listing endpoint banao.  
- Counterfactual simulation endpoint banao.  
- Report endpoint banao.  
- Input validation add karo.  
- Error handling add karo.  
- API tests likho.  
- API documentation verify karo.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANUlEQVR4nO3OQQmAABRAsSd49m4tA8nPaQJjWMGbCFuCLTOzV2cAAPzFvVZbdXw9AQDgtesBorcEPwOKyvQAAAAASUVORK5CYII=)  
**B11. React dashboard**  
- Dashboard shell banao.  
- Incident list view banao.  
- Risk summary cards banao.  
- Timeline view banao.  
- Event detail panel banao.  
- Evidence score display banao.  
- Confirmed vs hypothesis visual separation banao.  
- Attack graph view banao.  
- Node/edge details banao.  
- Counterfactual control toggles banao.  
- Before/after comparison banao.  
- Forensic report view banao.  
- Loading/error/empty states banao.  
- Basic accessibility check karo.  
- Dashboard ko API se connect karo.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANUlEQVR4nO3OQQmAABRAsSfYxKK/kJXEkyE8WcGbCFuCLTOzVXsAAPzFsVZ3dX4cAQDgvesB/vEF9H9odtUAAAAASUVORK5CYII=)  
**B12. Integration**  
- Dataset se backend ingestion test karo.  
- Normalizer ko AI-1 se connect karo.  
- AI-1 ko database se connect karo.  
- Graph output ko API se connect karo.  
- API ko dashboard se connect karo.  
- AI-1 output ko AI-2 se connect karo.  
- Counterfactual simulator ko dashboard se connect karo.  
- Complete end-to-end scenario run karo.  
- Logs aur error handling verify karo.  
- Re-run consistency check karo.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAAM0lEQVR4nO3OQQmAUBBAwSeILbyYdDP8jAaxgjcRZhLMNjNntQIA4C/uvTqq6+sJAADvPS2NA0FrXqf/AAAAAElFTkSuQmCC)  
**B13. Testing and security**  
- Unit tests likho.  
- Integration tests likho.  
- End-to-end tests likho.  
- Dataset validation tests likho.  
- API input tests likho.  
- Duplicate/missing/out-of-order logs test karo.  
- Unauthorized input handling test karo.  
- Secrets ko GitHub mein commit na karo.  
- .env ko .gitignore mein rakho.  
- LLM ko raw secrets na bhejo.  
- Uploaded files validate karo.  
- Docker container permissions check karo.  
- Dependency audit karo.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANklEQVR4nO3OQQmAABRAsSfYxZo/khWsYQLPJrCCNxG2BFtmZquOAAD4i3Ot7mr/egIAwGvXA4qjBdKlX6OKAAAAAElFTkSuQmCC)  
**B14. Evaluation**  
- Detection precision/recall/F1 calculate karo.  
- False-positive rate calculate karo.  
- Correlation precision/recall calculate karo.  
- Timeline ordering accuracy calculate karo.  
- Attack-path accuracy calculate karo.  
- Evidence ranking accuracy calculate karo.  
- Counterfactual blocking accuracy calculate karo.  
- Report citation accuracy calculate karo.  
- Scenario-wise results table banao.  
- Baseline vs proposed system compare karo.  
- Error analysis karo.  
- Limitations document karo.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANElEQVR4nO3OMQ0AIAwAwZIgBKn1gjJsdGLBABMhuZt+/JaZIyJmAADwi9VP1NMNAABu1AaU4gUeBSGW2wAAAABJRU5ErkJggg==)  
**B15. Documentation and final presentation**  
- Project README complete karo.  
- Architecture diagram banao.  
- Data-flow diagram banao.  
- Database ER diagram banao.  
- AI-1 workflow diagram banao.  
- AI-2 workflow diagram banao.  
- Dataset methodology likho.  
- Research methodology likho.  
- Evaluation methodology likho.  
- Results tables aur graphs banao.  
- Demo script banao.  
- Known limitations likho.  
- Future work likho.  
- Final report likho.  
- Presentation slides banao.  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANUlEQVR4nO3OQQmAABRAsSd49m4tA8nPaQJjWMGbCFuCLTOzV2cAAPzFvVZbdXw9AQDgtesBorcEPwOKyvQAAAAASUVORK5CYII=)  
**Part C: Recommended order of execution**  
**Milestone 1: Foundation**  
- GitHub repository  
- Folder structure  
- Canonical event schema  
- Synthetic generator  
- Ground truth  
- Basic tests  
**Milestone 2: Detection AI**  
- Rule-based detector  
- Correlation engine  
- Evidence score  
- First evaluation  
**Milestone 3: Reconstruction**  
- Timeline  
- NetworkX graph  
- Attack path  
- Structured output  
**Milestone 4: Backend and storage**  
- PostgreSQL  
- FastAPI  
- Ingestion and result APIs  
**Milestone 5: Counterfactual simulation**  
- MFA toggle  
- S3 policy toggle  
- Before/after delta  
**Milestone 6: AI-2 and dashboard**  
- Template report  
- Timeline UI  
- Graph UI  
- Control UI  
- Report UI  
**Milestone 7: Evaluation and final demo**  
- Multiple scenarios  
- Robustness tests  
- Metrics  
- Documentation  
- End-to-end demo  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANklEQVR4nO3OYQ1AABSAwc8mi5wvlAB6CKCAACr4Z7a7BLfMzFYdAQDwF+da3dX+9QQAgNeuB6fWBdZMUxZ2AAAAAElFTkSuQmCC)  
**Part D: Must-have vs optional features**  
**Must-have MVP**  
- Synthetic CloudTrail-style dataset  
- One complete IAM role-abuse scenario  
- Benign background events  
- Rule-based detection  
- Event correlation  
- Timeline reconstruction  
- Evidence scoring  
- NetworkX attack graph  
- One or two controls for counterfactual simulation  
- Template-based forensic report  
- Basic API  
- Basic dashboard  
- Evaluation metrics  
**Should-have**  
- Multiple attack scenarios  
- Simple ML anomaly detection  
- Public CloudTrail sample validation  
- Missing/duplicate/out-of-order robustness  
- Better graph interaction  
- AWS collector  
**Optional**  
- Azure collector  
- GCP collector  
- Real-time streaming  
- LLM-based AI-2  
- Deep-learning sequence model  
- Neo4j migration  
- Cloud deployment  
- VPC flow-log integration  
![](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAnEAAAACCAYAAAA3pIp+AAAABmJLR0QA/wD/AP+gvaeTAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAANklEQVR4nO3OQQmAABRAsScYxpg/h5VMYARvRrCCNxG2BFtmZquOAAD4i3Ot7mr/egIAwGvXA224BcUMk6pDAAAAAElFTkSuQmCC)  
**Final project definition**  
AI-1:  
 Detects and reconstructs cloud incidents from security events.  
   
 AI-2:  
 Explains AI-1 findings with evidence-backed forensic reports.  
   
 Full AI-IDS:  
 Ingests logs, normalizes events, detects incidents, reconstructs timelines  
 and attack paths, simulates defensive controls, explains results, and shows  
 all findings in a dashboard.  
   
