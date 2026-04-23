CHAPTER 4: RESULTS AND DISCUSSION

4.1 Overview
This chapter presents the implementation outcomes of the multi-role Expense Management System and discusses the evidence gathered during functional, security, and privacy validation. The chapter aligns with Security and Privacy by Design (SPbD) principles introduced in earlier chapters and focuses on measurable system behavior under real test conditions.

To maintain continuity with Chapters 1, 2, and 3, this chapter is structured to answer three practical questions:
- Was the proposed solution implemented as designed?
- Do test outcomes support claims of functional correctness and security/privacy improvement?
- What limitations and improvement opportunities remain after deployment and validation?

4.1.1 Link to Prior Chapters
Chapter 1 defined the project problem, objectives, and SPbD motivation. Chapter 2 provided theoretical and methodological grounding. Chapter 3 translated those requirements into architecture, controls, and design artefacts. This chapter therefore serves as the empirical layer of the study, showing what happened when the proposed controls and modules were implemented and tested in practice.

4.1.2 Evidence Model Used in This Chapter
Evidence is presented in four forms:
- Configuration evidence (hardware/software environment tables).
- Behavioral evidence (module test cases and workflow outputs).
- Security evidence (Bandit static analysis and OWASP ZAP dynamic analysis).
- User and operational evidence (evaluation outcomes, deployment issues, and recommendations).

4.1.3 Writing Guidance for Final Dissertation Version
When replacing placeholders, keep each subsection evidence-driven:
- Start with what was tested or measured.
- Present the result in specific terms (counts, pass/fail, severity, percentage, mean score).
- Interpret what that result means for your objectives.
- State one implication for practice or future work.

Researcher Note:
- Keep all figure captions below figures.
- Keep all table captions above tables.
- For every screenshot, add 2-4 lines explaining what is visible and why it matters.
- Replace all bracketed placeholders with your final evidence.

4.2 Hardware Specification
This section describes the hardware environment used for development, testing, and demonstration.

Table 4.1 Computer Specifications Needed
| Item | Minimum Requirement | Actual Used in Study | Comment |
| --- | --- | --- | --- |
| Processor | Intel Core i3 / AMD equivalent | [Fill] | Supports Flask, MySQL, and scanning tools |
| RAM | 8 GB | [Fill] | Recommended for browser + DB + scanner |
| Storage | 256 GB SSD | [Fill] | Fast local environment and log storage |
| OS | Windows 10/11 or Linux | [Fill] | Development and tool compatibility |
| Network | Stable internet/LAN | [Fill] | For package installs and testing |

Table 4.2 Mobile Device Requirements
| Item | Minimum Requirement | Actual Device(s) Used | Comment |
| --- | --- | --- | --- |
| OS | Android 10+/iOS 14+ | [Fill] | Used for responsive UI checks |
| Browser | Chrome/Safari latest | [Fill] | Used for mobile web validation |
| RAM | 3 GB+ | [Fill] | Smooth interaction with dashboards |
| Screen | 5.5 inch+ | [Fill] | Verifies responsive components |

Suggested Screenshot(s):
- Figure 4.1: Development machine properties window.
- Figure 4.2: Mobile device browser view of login/dashboard.

Researcher Comment to Fill:
- Describe whether performance differed between desktop and mobile testing.

4.2.1 Contextual Interpretation for Hardware Section
In your final write-up, explain how hardware resources influenced reliability of testing outputs. For example, low memory or unstable network can affect scanner performance, page load timing, and reproducibility of security scans. Clarify whether your environment represented a realistic deployment baseline or a constrained development setup.

Sample Narrative Starter:
The selected hardware profile provided sufficient capacity to run the web server, database service, browser-based test sessions, and security analysis tools concurrently. This ensured that observed defects were attributable to application behavior rather than infrastructure instability.

4.3 Software Requirements
This section identifies software tools and browser environments used to execute and validate the system.

Table 4.3 Mobile Phone Web Browsers
| Browser | Version Tested | Pages Tested | Result |
| --- | --- | --- | --- |
| Chrome (Android) | [Fill] | Login, Dashboard, New Expense | [Pass/Issue] |
| Edge Mobile | [Fill] | Audit Logs, Reports | [Pass/Issue] |
| Safari (iOS) | [Fill] | Login, Profile, Forgot Password | [Pass/Issue] |

Table 4.4 Computer Web Browsers
| Browser | Version Tested | Pages Tested | Result |
| --- | --- | --- | --- |
| Chrome Desktop | [Fill] | Full workflow | [Pass/Issue] |
| Microsoft Edge | [Fill] | Full workflow | [Pass/Issue] |
| Firefox | [Fill] | Authentication + Reports | [Pass/Issue] |

Development and Validation Tools Used:
- Python 3.13 (virtual environment)
- Flask and MySQL backend stack
- Bootstrap + JavaScript frontend
- Bandit (SAST) for Python code scanning
- OWASP ZAP (DAST) for runtime web security testing

Suggested Screenshot(s):
- Figure 4.3: Browser compatibility test matrix evidence.
- Figure 4.4: Tooling environment (terminal with virtual environment and tool versions).

4.3.1 Contextual Interpretation for Software Section
Use this subsection to justify tool selection, especially for security and privacy claims:
- Bandit is suitable for Python-focused static risk discovery.
- ZAP is suitable for black-box runtime behavior checks.
- Browser matrix testing supports accessibility and usability claims.

Sample Narrative Starter:
The software stack and validation tools were selected based on availability, compatibility with the project architecture, and relevance to SPbD verification goals. Combining framework-level testing with independent scanning tools improved confidence in both functional correctness and security posture.

4.4 Test Plan
This section explains how the system was tested to ensure functionality, reliability, and security.

Testing in this study followed a risk-informed approach. High-priority flows were tested first, especially authentication, authorization boundaries, password recovery, audit traceability, and approval workflow transitions. This sequence was chosen because these modules directly affect confidentiality, integrity, accountability, and business continuity.

4.4.1 Quality Objectives
The testing objectives were:
- Verify correctness of core business operations (authentication, expense submission, approvals, reporting).
- Verify secure behavior under common attack conditions (input abuse, token misuse, unauthorized access).
- Verify privacy controls (consent handling, role-based visibility, audit traceability).
- Verify usability of key modules for different user roles.

4.4.2 Integration Testing
Integration testing was used to confirm that components interacted correctly. The following interfaces were prioritized:
- Authentication + session lifecycle + role authorization.
- Expense workflow + project/category governance.
- Audit logging + suspicious activity attendance handling.
- Password reset token generation + email delivery + reset completion.

Researcher Comment to Fill:
- State whether bottom-up or top-down flow was used first in your practical testing sequence.

4.4.3 System Testing
System testing validated the complete application in an environment similar to deployment, focusing on:
- End-to-end role journeys.
- Error-handling and resilience.
- Security/privacy controls under realistic usage.

4.4.4 Test Data Design and Traceability
To avoid weak conclusions, define representative test data for each role and module:
- Valid and invalid credentials.
- Active and inactive user accounts.
- Authorized and unauthorized role actions.
- Valid and malformed form input payloads.
- Suspicious event records for audit attendance workflows.

Traceability Guidance:
For each test case, map expected behavior to at least one requirement from Chapter 1 or Chapter 3. This makes your Chapter 4 findings defensible during supervision and viva discussion.

4.4.5 Entry and Exit Criteria (Recommended Add-on)
Entry Criteria:
- Core modules deployed and accessible.
- Test accounts and baseline data prepared.
- Logging and scan tools configured.

Exit Criteria:
- All priority test cases executed.
- Critical failures resolved or explicitly documented.
- Security scan outputs captured and interpreted.
- Remaining risks classified with mitigation plan.

Table 4.5 Login Module Test Cases
| Test ID | Test Scenario | Expected Result | Actual Result | Status | Evidence |
| --- | --- | --- | --- | --- | --- |
| LGN-01 | Valid login with active account | Redirect to dashboard | [Fill] | [Pass/Fail] | [Figure 4.x] |
| LGN-02 | Invalid password | Error message + failed audit event | [Fill] | [Pass/Fail] | [Figure 4.x] |
| LGN-03 | Inactive account login attempt | Access denied + admin alert workflow | [Fill] | [Pass/Fail] | [Figure 4.x] |

Table 4.6 Signup and Activation Module Test Cases
| Test ID | Test Scenario | Expected Result | Actual Result | Status | Evidence |
| --- | --- | --- | --- | --- | --- |
| SGN-01 | New user registration | Account created as inactive | [Fill] | [Pass/Fail] | [Figure 4.x] |
| SGN-02 | Duplicate email registration | Validation error shown | [Fill] | [Pass/Fail] | [Figure 4.x] |
| SGN-03 | Admin activation and role assignment | User becomes active + notification sent | [Fill] | [Pass/Fail] | [Figure 4.x] |

Table 4.7 Forgot Password Module Test Cases
| Test ID | Test Scenario | Expected Result | Actual Result | Status | Evidence |
| --- | --- | --- | --- | --- | --- |
| FP-01 | Submit known email | Generic response + reset email sent | [Fill] | [Pass/Fail] | [Figure 4.x] |
| FP-02 | Open tokenized reset link | Reset form displayed | [Fill] | [Pass/Fail] | [Figure 4.x] |
| FP-03 | Submit new password | Password updated + login works | [Fill] | [Pass/Fail] | [Figure 4.x] |
| FP-04 | Reuse old reset token | Rejected as already used/invalid | [Fill] | [Pass/Fail] | [Figure 4.x] |

Table 4.8 Expense Submission Module Test Cases
| Test ID | Test Scenario | Expected Result | Actual Result | Status | Evidence |
| --- | --- | --- | --- | --- | --- |
| EXP-01 | Create valid expense | Record saved in pending state | [Fill] | [Pass/Fail] | [Figure 4.x] |
| EXP-02 | Upload receipt attachment | File accepted and linked | [Fill] | [Pass/Fail] | [Figure 4.x] |
| EXP-03 | Submit invalid/empty critical field | Validation prevents submission | [Fill] | [Pass/Fail] | [Figure 4.x] |

Table 4.9 Approval and Update Module Test Cases
| Test ID | Test Scenario | Expected Result | Actual Result | Status | Evidence |
| --- | --- | --- | --- | --- | --- |
| APR-01 | Line manager approves expense | Status updated and logged | [Fill] | [Pass/Fail] | [Figure 4.x] |
| APR-02 | Finance manager final approval | Final status and financial trail | [Fill] | [Pass/Fail] | [Figure 4.x] |
| APR-03 | Unauthorized role attempts approval | Access denied and audited | [Fill] | [Pass/Fail] | [Figure 4.x] |

Table 4.10 Audit and Monitoring Module Test Cases
| Test ID | Test Scenario | Expected Result | Actual Result | Status | Evidence |
| --- | --- | --- | --- | --- | --- |
| AUD-01 | View audit logs as authorized user | Logs visible with filters | [Fill] | [Pass/Fail] | [Figure 4.x] |
| AUD-02 | Attend suspicious events | Unattended count decreases | [Fill] | [Pass/Fail] | [Figure 4.x] |
| AUD-03 | Notification badge refresh | Bell badge count updates after attend | [Fill] | [Pass/Fail] | [Figure 4.x] |

N.B. All core modules must be tested and evidenced.

4.5 Security and Privacy Validation
This section demonstrates practical security validation using static and dynamic analysis, aligned to SPbD controls presented earlier.

Security and privacy validation is interpreted using defense-in-depth rather than single-tool pass/fail logic. A low number of high-severity findings does not automatically prove security completeness; instead, confidence is increased when code-level checks, runtime checks, and access-control behavior all converge toward expected outcomes.

4.5.1 SPbD Validation Focus
The validation concentrated on:
- Secure authentication, session handling, and role checks.
- Confidentiality and integrity of sensitive data.
- Detectability of suspicious behavior through audit trails.
- User privacy controls (data minimization, consent, controlled access).

4.5.2 Dynamic Security Testing Using OWASP ZAP (DAST)
OWASP ZAP was used to test the running web application for runtime vulnerabilities such as missing headers, cookie weaknesses, and insecure responses.

Interpretation Guidance:
When discussing ZAP outcomes, separate findings into categories:
- Confirmed exploitable weaknesses.
- Configuration hardening opportunities.
- Informational observations requiring monitoring.

Do not overstate scanner output. State what was verified manually after each alert and what remediation was actually implemented.

Recommended Procedure (for write-up consistency):
1. Start the application in test mode.
2. Configure ZAP target and spider relevant pages.
3. Run passive scan first, then active scan on authorized scope.
4. Export alerts and classify by risk/severity.
5. Re-test after fixes to demonstrate improvement.

Suggested Screenshot(s) and Figure Captions:
- Figure 4.5: ZAP target tree showing scoped URLs for the Expense Management System.
- Figure 4.6: ZAP alerts summary by risk level.
- Figure 4.7: Example alert detail panel (selected vulnerability and affected URL).
- Figure 4.8: Post-remediation ZAP scan showing reduced/acceptable risk profile.

Researcher Comment to Fill:
- Mention the ZAP version used.
- State scan date and scan scope.
- Explain why any residual medium/low alerts were accepted or mitigated.

Table 4.11 ZAP Findings Summary
| Alert Category | Risk Level | Count | Remediation Action | Retest Status |
| --- | --- | --- | --- | --- |
| [Fill] | High/Medium/Low | [Fill] | [Fill] | [Open/Closed] |
| [Fill] | High/Medium/Low | [Fill] | [Fill] | [Open/Closed] |
| [Fill] | High/Medium/Low | [Fill] | [Fill] | [Open/Closed] |

Optional Add-on Table 4.11A Risk Acceptance Register
| Finding | Why Not Fully Removed | Compensating Control | Review Date |
| --- | --- | --- | --- |
| [Fill] | [Fill] | [Fill] | [Fill] |

4.5.3 Static Security Testing Using Bandit (SAST)
Bandit was used to statically analyze Python source code and identify risky coding patterns.

Bandit Baseline Summary from Project Report (bandit-report.json generated on 2026-04-12):
- Total lines scanned: 4,415
- Severity High: 0
- Severity Medium: 14
- Severity Low: 7
- Dominant categories observed: B608 (query construction warnings), B110 (try/except/pass warnings)

Suggested Screenshot(s):
- Figure 4.9: Bandit command execution in terminal.
- Figure 4.10: Bandit summary output (high/medium/low totals).
- Figure 4.11: Sample Bandit finding details and file reference.

Researcher Comment to Fill:
- Re-run Bandit before final submission and replace counts if changed.
- Explain which findings are true risks versus context-specific false positives.

Interpretation Guidance:
In your narrative, emphasize that static analysis highlights potential issues, not guaranteed exploits. For each medium-severity finding, indicate whether it was:
- Remediated in code.
- Justified as low exploitability in current context.
- Deferred with documented monitoring or future refactor action.

Table 4.12 Bandit Findings Interpretation
| Bandit Rule | Observation | Risk Interpretation | Action Taken |
| --- | --- | --- | --- |
| B608 | Dynamic query pattern flagged | Potential SQL injection concern if input is unsafe | Confirm parameterization and sanitize scope |
| B110 | try/except/pass blocks flagged | Error suppression can hide failures | Replace pass with explicit logging/handling where needed |
| [Fill] | [Fill] | [Fill] | [Fill] |

4.5.4 Privacy Validation Evidence
This subsection demonstrates that privacy requirements were implemented and observable in the system behavior.

Use this subsection to explicitly connect results to privacy principles:
- Data minimization: show only essential fields are collected.
- Purpose limitation: show captured data is tied to defined workflows.
- Access limitation: show role-specific visibility boundaries.
- Accountability: show auditable records for sensitive operations.

Suggested Screenshot(s):
- Figure 4.12: Registration consent capture flow.
- Figure 4.13: Role-based data visibility differences across users.
- Figure 4.14: Audit evidence for sensitive actions (login attempts, role changes, password reset events).

Short Write-up Guidance:
- Explain how consent was collected and stored.
- Explain how role-based restrictions limit unnecessary exposure.
- Explain how audit logs support accountability and privacy assurance.

4.6 Implementation Plan
The implementation phase translated design artifacts from earlier chapters into an operational prototype with phased delivery and testing.

Implementation was iterative. Features were released in increments, then re-tested after each significant security or workflow update. This reduced regression risk and improved traceability between defects, fixes, and verification evidence.

System Overview:
The implemented system is a web-based multi-role expense platform that supports secure authentication, expense lifecycle management, approvals, reporting, user administration, and compliance-focused audit visibility.

System Description:
The system supports at least five organizational roles (Employee, Line Manager, Finance Manager, Audit Officer, Administrator), each with bounded permissions. Security is integrated into business flow through CSRF protection, session controls, validation, logging, and monitored account workflows.

Organizational Awareness and Approval:
The prototype was presented to intended stakeholders for review of utility, security posture, and usability, with feedback incorporated into iterative enhancements.

Documents and Materials Procurement:
Implementation used open-source technologies and standard developer tooling, reducing cost while preserving alignment with SPbD outcomes.

Table 4.13 Implementation Plan
| Strategy/Phase | Activity | Responsible Person(s) | Duration | Status | Evidence |
| --- | --- | --- | --- | --- | --- |
| Planning | Requirements refinement and scope lock | Researcher/Supervisor | [Fill] | [Done/In progress] | [Figure/Table] |
| Development | Backend and frontend implementation | Researcher | [Fill] | [Done/In progress] | [Figure/Table] |
| Security Testing | Bandit and ZAP scans | Researcher | [Fill] | [Done/In progress] | [Figure/Table] |
| Validation | Integration and system testing | Researcher/Test users | [Fill] | [Done/In progress] | [Figure/Table] |
| Documentation | Reporting and chapter write-up | Researcher | [Fill] | [Done/In progress] | [Figure/Table] |

4.7 Evaluation
Evaluation assesses usability, functionality, and practical acceptability of the system.

4.7.1 Evaluation Instrument Context
If Likert-scale evaluation is used, define the exact interpretation bands before presenting scores.

Table 4.14A Suggested Likert Interpretation Guide
| Mean Range | Interpretation |
| --- | --- |
| 4.21 - 5.00 | Very High Acceptability |
| 3.41 - 4.20 | High Acceptability |
| 2.61 - 3.40 | Moderate Acceptability |
| 1.81 - 2.60 | Low Acceptability |
| 1.00 - 1.80 | Very Low Acceptability |

Weighted Mean Formula (write in your preferred formatting style in the final document):
Weighted Mean equals the sum of score-frequency products divided by the total number of responses.

Researcher Comment to Fill:
- If you have formal respondents, provide exact counts and demographic split.
- If this is pilot/internal evaluation, state participant profile clearly.

Table 4.14 Respondent Profile
| Category | Count | Percentage |
| --- | --- | --- |
| Employees | [Fill] | [Fill] |
| Line Managers | [Fill] | [Fill] |
| Finance Managers | [Fill] | [Fill] |
| Audit Officers | [Fill] | [Fill] |
| Administrators | [Fill] | [Fill] |
| Total | [Fill] | 100% |

Table 4.15 System Acceptability (User-Friendliness)
| Criterion | Mean Score (1-5) | Interpretation | Comment |
| --- | --- | --- | --- |
| Ease of login and navigation | [Fill] | [Fill] | [Fill] |
| Clarity of forms and feedback | [Fill] | [Fill] | [Fill] |
| Learnability for new users | [Fill] | [Fill] | [Fill] |

Table 4.16 System Acceptability (Functionality)
| Criterion | Mean Score (1-5) | Interpretation | Comment |
| --- | --- | --- | --- |
| Expense workflow completeness | [Fill] | [Fill] | [Fill] |
| Approval chain correctness | [Fill] | [Fill] | [Fill] |
| Audit and monitoring utility | [Fill] | [Fill] | [Fill] |
| Security/privacy confidence | [Fill] | [Fill] | [Fill] |

4.8 Findings and Interpretation
4.8.1 Problems Observed in Existing/Manual Process
Before automation, key issues generally included delayed approvals, weak traceability, inconsistent record handling, and low visibility of suspicious actions.

Interpretive Guidance:
Avoid only listing problems. For each problem, state:
- Operational effect (time, error rate, visibility gap).
- Security/privacy implication.
- How the implemented module changed the baseline condition.

Table 4.17 Problems Encountered in Existing Process
| Problem Area | Evidence from Participants/Observation | Impact |
| --- | --- | --- |
| Delayed approval cycles | [Fill] | Operational inefficiency |
| Incomplete audit trails | [Fill] | Poor accountability |
| Password/account recovery friction | [Fill] | User lockout and support overhead |
| Limited real-time risk visibility | [Fill] | Late response to anomalies |

4.8.2 Modules Developed to Address Problems
The implemented modules map directly to identified operational and security problems.

Sample Interpretation Starter:
The module mapping demonstrates solution relevance because each high-frequency operational pain point has a corresponding technical control or automation feature. This alignment supports the claim that the prototype is not only functional but purpose-fitted to the identified context.

Table 4.18 Module-to-Problem Mapping
| Problem | Implemented Module | Result Achieved |
| --- | --- | --- |
| Access control gaps | RBAC + secured authentication | Role-limited access and traceable login activity |
| Poor transparency | Audit logs + suspicious attendance flow | Better incident visibility and handling |
| Recovery difficulties | Forgot password + token reset | Reduced dependency on manual admin resets |
| Slow approvals | Approval workflow + notifications | Faster decision cycle and tracking |

4.8.3 Tools and Technologies Used
Table 4.19 Tools and Technologies
| Category | Tool/Technology | Purpose |
| --- | --- | --- |
| Backend | Flask (Python) | Business logic and API routes |
| Database | MySQL | Persistent data store |
| Frontend | Bootstrap, JS | UI and interaction |
| SAST | Bandit | Static code security checks |
| DAST | OWASP ZAP | Runtime web vulnerability assessment |
| Logging | Python logging + audit tables | Forensics and compliance evidence |

4.8.4 Deployment and Operational Issues
Table 4.20 Deployment Issues
| Issue | Cause | Mitigation | Outcome |
| --- | --- | --- | --- |
| Port conflicts in local testing | Existing stale process | Kill listener and restart clean server | Stable test run |
| SMTP config mismatch | AUTH/TLS mismatch in local sink | Align sender credentials/protocol | Email delivery validated |
| Environment drift | Different runtime flags | Explicit local overrides for testing | Consistent behavior |

4.8.6 Results Synthesis Against Project Objectives
Use a short objective-by-objective synthesis at the end of Section 4.8:
- Objective 1 (secure multi-role access): [Met/Partially met], evidence from [tables/figures].
- Objective 2 (privacy-preserving handling): [Met/Partially met], evidence from [tables/figures].
- Objective 3 (auditability and forensic support): [Met/Partially met], evidence from [tables/figures].
- Objective 4 (practical validation through SAST/DAST): [Met/Partially met], evidence from [tables/figures].

4.8.5 Recommended Features
Table 4.21 Recommended Future Enhancements
| Recommendation | Priority | Rationale |
| --- | --- | --- |
| MFA for privileged roles | High | Strengthen account protection |
| Scheduled automated security scans | High | Continuous assurance over time |
| Expanded privacy dashboard | Medium | Better transparency for data subjects |
| Advanced anomaly analytics | Medium | Earlier threat detection |
| Automated compliance reporting | Medium | Reduce manual reporting workload |

4.9 Chapter Summary
Chapter 4 demonstrated that the proposed Expense Management System can be implemented and validated in a manner consistent with SPbD objectives. Functional and integration tests showed that core modules operated as expected, while security/privacy validation using Bandit and OWASP ZAP provided practical assurance evidence. The findings indicate meaningful improvements in access control, accountability, and operational visibility when compared with less structured manual processes. Remaining enhancements have been identified to support future hardening and scale.

4.10 Limitations and Threats to Validity
No empirical chapter is complete without limitations. Consider documenting the following if applicable:
- Limited participant size for evaluation.
- Testing performed in a controlled rather than production environment.
- Scanner findings dependent on configured scope and authentication depth.
- Time-bounded testing window that may not expose long-term operational issues.

Sample Limitation Paragraph:
Although the results show positive functional and security/privacy outcomes, findings should be interpreted within the constraints of the study context, including sample size, environment realism, and the finite duration of scanning and user evaluation activities.

4.11 Transition to Chapter 5
Chapter 5 should build directly from this evidence by summarizing conclusions, practical implications for local software development practice, and prioritized future enhancements based on unresolved risks and stakeholder recommendations.

------------------------------------------------------------
SCREENSHOT CHECKLIST (Quick Reference)
------------------------------------------------------------
- Figure 4.1: Development hardware specs
- Figure 4.2: Mobile app/web view
- Figure 4.3: Browser compatibility evidence
- Figure 4.4: Tool versions / environment setup
- Figure 4.5: ZAP target scope
- Figure 4.6: ZAP alert summary
- Figure 4.7: ZAP alert detail
- Figure 4.8: ZAP retest after remediation
- Figure 4.9: Bandit command execution
- Figure 4.10: Bandit summary output
- Figure 4.11: Bandit finding detail
- Figure 4.12: Consent capture flow
- Figure 4.13: Role-based visibility difference
- Figure 4.14: Audit trail evidence

Anti-Plagiarism Reminder for Final Submission:
- Keep this draft as a guide and rewrite parts in your own academic voice.
- Replace placeholders with your own measured values, screenshots, and interpretations.
- Add citations where frameworks, standards, or third-party claims are mentioned.
- Ensure every interpretation paragraph reflects your actual observed evidence.
