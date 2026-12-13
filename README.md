# ph4ntom Vitrum 🧪

> **Closed-Access *In-Vitro* Malware Dissection, Deterministic Threat Intelligence & Upstream Disruption Platform**  
> An institutional-grade, strictly non-executing binary reverse-engineering and proactive threat intelligence environment engineered to turn opaque multi-stage malware and live adversary infrastructure into verified defensive action.

[![IDA Pro 9.x Ecosystem](https://img.shields.io/static/v1?label=IDA%20Pro&message=9.0%E2%80%939.5&color=blueviolet&style=flat-square)](https://github.com/ph4ntom-rev/ph4ntom-ida-bridge)
[![Platform Release](https://img.shields.io/static/v1?label=Platform&message=v1.0.2&color=blue&style=flat-square)](#-core-platform-pillars)
[![Dissection Policy](https://img.shields.io/static/v1?label=Dissection&message=strict%20static%20%28in-vitro%29&color=00897b&style=flat-square)](#1-sealed-glass-in-vitro-container--multi-architecture-dissection)
[![Architecture](https://img.shields.io/static/v1?label=Architecture&message=0-Token%20Core%20%2B%20Conditional%20AI&color=0277bd&style=flat-square)](#-how-deterministic-analysis--ai-escalation-work-when-ai-turns-on)
[![MalwareBazaar](https://img.shields.io/static/v1?label=MalwareBazaar&message=First-Seen%20Payloads&color=d32f2f&style=flat-square)](https://bazaar.abuse.ch/user/49805/)
[![ThreatFox](https://img.shields.io/static/v1?label=ThreatFox&message=Verified%20C2%20IOCs&color=f57c00&style=flat-square)](https://threatfox.abuse.ch/user/53753/)
[![Upstream Impact](https://img.shields.io/static/v1?label=Upstream%20Impact&message=Live%20Disruption&color=2e7d32&style=flat-square)](#-verified-operational-track-record)
[![Distribution Policy](https://img.shields.io/static/v1?label=Distribution&message=closed%20%7C%20vetted%20access%20only&color=critical&style=flat-square)](#-restricted-access--institutional-inquiries)

<p align="left">
  🇬🇧 <strong>English (Primary)</strong> &nbsp;·&nbsp; 🇷🇺 <a href="README.ru.md"><strong>Русская версия (README.ru.md)</strong></a>
</p>

---

> [!IMPORTANT]
> ### 🔒 Proprietary & Restricted Distribution Notice
> **ph4ntom Vitrum** is a closed-access security engineering and cyber threat intelligence platform. All source code, internal architecture, unpacking engines, detection logic, and operational workflows are strictly proprietary and maintained in an **isolated private environment** to protect intellectual property and prevent adversary adaptation.
>
> This public repository serves exclusively as an **executive capability overview and independently verifiable track-record summary**.  
> **Access is granted solely by the project owner to verified national/sectoral CERT/CSIRT teams, enterprise DFIR/SOC units, and vetted security researchers (`owner@ph4ntom-rev.uz`).**

---

## 🛡️ Executive Overview

Modern threat operations combine multi-layer encrypted, zero-detection (*FUD*) implants with rapidly rotating phishing, traffic-distribution, and command-and-control (C2) ecosystems. Conventional dynamic sandboxes routinely stall on anti-emulation gates or alert operators via live network beacons, while generic AI wrappers hallucinate technical facts and fail on intentionally corrupted binary containers.

**ph4ntom Vitrum** (*in vitro* — *"behind sealed glass"*) unifies **non-executing static reverse engineering**, **deterministic cryptographic and structural verification**, and **evidence-backed cyber threat intelligence** into a single closed-loop platform — dissecting hostile artifacts without executing sample processes on the host and converting extracted intelligence into verified upstream disruption.

---

## ⚡ Core Platform Pillars

### 1. Sealed-Glass (*In-Vitro*) Container & Multi-Architecture Dissection
- **Zero-Execution Isolation:** Inspects complex submissions (up to **2 GB**) strictly statically — zero host execution, zero live debugger attachment, and zero outbound network contact with adversary infrastructure.
- **Pure In-Memory Container & Disk-Image Dissection:** Unpacks nested archives, disk images, and installer formats directly in RAM (`ZIP/AES`, `DMG/HFS+/ISO9660`, `MSI`, `Universal Mach-O`, and intentionally tampered or pseudo-encrypted mobile packages) without exposing raw unencrypted payloads on persistent storage.
- **Multi-Platform Capability-Graph & Stub Micro-Emulation:** Evaluates structural OS capability graphs across `PE/PE32+` (native C/C++ and `.NET`, including authenticated configuration recovery), `ELF` (`x86`, `x86_64`, `ARM`, `ARM64`, `MIPS`, `PowerPC`, `RISC-V` with segment integrity verification), `Mach-O`, `Android DEX/AXML/JNI` (enforcing binary `AndroidManifest.xml` capability gating against benign mobile UI frameworks), and `JVM` bytecode — paired with statistical/algebraic cipher stripping, thread-safe isolated zero-syscall CPU stub micro-emulation (`x86`/`x86_64` `SSE/AVX`, `ARM64` `NEON`), and headless **IDA Pro 9.5** orchestration.

### 2. Proactive Cyber Threat Intelligence (CTI) & Upstream Disruption
- **Adversary Ecosystem Mapping:** Correlates disparate malware builds, phishing kits, biometric/identity-harvesting traps, forged state/enterprise portals, and traffic-distribution clusters into unified campaign profiles using cryptographic certificate lineages, structural code DNA, and infrastructure fingerprints.
- **Zero-Collateral Attribution Hygiene:** Enforces strict pre-publication sterility controls that filter out clean desktop/mobile SDK runtimes and commercial wrapper stubs, prevent cross-family and cross-platform attribution bleed, and separate shared cloud/CDN/PaaS surfaces from dedicated adversary servers before any indicator leaves the platform.
- **Actionable Upstream & CERT Packaging:** Produces standardized, evidence-backed intelligence deliverables (`OASIS STIX 2.1`, multi-stage opcode-anchored `YARA`, `Suricata` network signatures, `TLP:CLEAR` / `TLP:AMBER` advisories, and registrar/hosting abuse dossiers) ready for upstream neutralization and national `FIRST.org` CERT/CSIRT coordination.

### 3. Deterministic Epistemic Assurance & Adversarial AI Hardening
- **Zero-Hallucination Publication Gate:** AI reasoning is never trusted on faith. Every technical statement is bound to an explicit epistemic confidence tier (*Confirmed*, *Inferred*, or *Unverified*) and subjected to deterministic programmatic and cryptographic verification against ground-truth binary and disassembly evidence prior to release.
- **Immunity to Binary Prompt Injection:** Built-in defensive screening neutralizes adversarial LLM instructions and invisible Unicode smuggling embedded inside hostile binary strings, package manifests, and document macros — turning evasion attempts into documented forensic indicators.

### 4. Sovereign Data Residency & Air-Gapped Readiness
- Engineered for organizations operating under strict confidentiality, regulatory, or national data-residency mandates (`TLP:AMBER+STRICT` / `TLP:RED`).
- Supports fully offline, air-gapped on-premise deployments alongside hybrid enterprise workflows, with granular role-based access control and zero external sample uploads.

---

## 🧠 How Deterministic Analysis & AI Escalation Work (When AI Turns On)

**ph4ntom Vitrum** is engineered around a **deterministic-first** architecture rather than an "LLM-for-everything" wrapper. Language models are optional, strictly gated, and invoked only when deterministic binary dissection leaves concrete reverse-engineering questions unresolved.

### 1. Deterministic Stage-1 Core Always Runs First (`0` LLM Tokens)
Every submitted artifact first passes through a deterministic static pipeline consuming **`0` LLM tokens**:
- Pure in-memory container and disk-image extraction (`ZIP/AES`, `DMG/HFS+/ISO9660`, `MSI`, `Universal Mach-O`, tampered mobile archives);
- Binary header, symbol, certificate, and bytecode parsing (`PE/.NET`, `ELF`, `Mach-O`, `Android DEX/AXML/JNI`, `JVM`);
- Multi-platform OS capability-graph evaluation (including binary `AndroidManifest.xml` permission/service gating) and stock desktop/mobile SDK & benign-signer verification;
- Algorithmic, statistical, and authenticated `.NET` configuration decryption alongside thread-safe isolated zero-syscall CPU stub micro-emulation (`x86`/`x86_64` `SSE/AVX`, `ARM64` `NEON`);
- Deterministic headless **IDA Pro 9.5** function ranking and telemetry (when configured for native targets).

**AI is never used** to parse binary headers, compute cryptographic digests, unpack standard containers, or guess basic file structure.

### 2. Three Explicit Operating Modes & Exact AI Trigger Conditions

| Operating Mode | LLM Token Usage | Exact Behavior & Escalation Logic |
| :--- | :---: | :--- |
| **`Autonomous Mode`** | **`0` Tokens** *(AI Disabled)* | Runs strictly on deterministic unpackers, architectural capability invariants, isolated CPU stub micro-emulation, and verified report templates. Designed for continuous high-volume triage and strict air-gapped deployments. If a bespoke protection layer cannot be stripped deterministically, it is flagged explicitly as unresolved rather than guessed. |
| **`Hybrid Mode`** | **Conditional** *(On Demand Only)* | Executes the full deterministic Stage-1 engine first. **If deterministic analysis verifies a clean signed/stock binary, or recovers the inner payload, C2 endpoints, and capability profile, the workflow completes immediately without invoking an LLM.** AI escalation turns on **only** under the four specific trigger conditions listed below. |
| **`Full AI-Assisted Mode`** | **Always Active** *(Interactive RE)* | Always runs the AI + headless **IDA Pro 9.5** decompilation and static decoder synthesis loop on top of the completed Stage-1 deterministic dossier for deep code walkthroughs and custom protocol analysis. |

In **`Hybrid Mode`**, an AI reverse-engineering agent (cloud LLM or local on-premise model via `Ollama`, driving headless **IDA Pro 9.5** through [ph4ntom-ida-bridge](https://github.com/ph4ntom-rev/ph4ntom-ida-bridge) and an AST-sandboxed static Python decoder runner) turns on **only in these exact cases**:
1. **Unresolved Encryption or Virtualization:** High-entropy encrypted layers, custom bytecode virtual machines (`VM`), or heavy Mixed Boolean-Arithmetic (`MBA`) native obfuscation remain intact after deterministic unpacking and micro-emulation;
2. **Ambiguous Native Binary Signals:** Native binaries (`PE`, `ELF`, `Mach-O`, `JNI .so`) exhibit suspicious structural or import signals without confirmed configuration/C2 recovery or a decisive deterministic capability profile;
3. **Explicit Analyst Inquiry:** A human analyst explicitly asks a custom reverse-engineering question or requests a function-level logic explanation;
4. **Malformed Container Rescue:** A severely damaged or non-standard container triggers a deterministic parser exception and requires assisted static fallback inspection.

### 3. Strict Boundaries & Honest Limitations (Zero Exaggeration)
- **What AI Cannot Do:** The model never executes or debugs the sample, never sees unsanitized prompt-injection lures as system instructions, and cannot publish unverified claims. A deterministic post-verifier cross-checks every `SHA-256` digest, **IDA Pro 9.5** session proof, epistemic confidence label (*Confirmed* / *Inferred* / *Unverified*), and host-path hygiene rule before any report is accepted.
- **Sober Engineering Scope:** The platform does not claim universal autonomous decryption or inflated percentage guarantees. Commodity packers, standard/statistical encryption schemes, signed-binary overlay anomalies, and well-defined OS capability triads are handled deterministically without AI; novel custom virtualizers, bespoke multi-stage cryptographic protocols, and heavily mutated native targets still require **IDA Pro 9.5** decompilation or human reverse-engineer review.

---

## 🎯 Threat & Deliverable Coverage Matrix

| Domain | Supported Artifact & Threat Scope | Verified Operational Output |
| :--- | :--- | :--- |
| **Mobile Threats & Banking RATs** | Multi-stage encrypted Android droppers, tampered APK containers, native `JNI` loaders, screen-streaming HVNC, covert device-pairing & call/SMS interception implants | Unpacked inner payloads, extracted C2 endpoints & cryptographic keys, signing certificate intelligence, multi-layer `YARA` |
| **Native Desktop, macOS & Server Implants** | `PE/PE32+` (`.NET`, native C/C++), `DMG/HFS+/ISO9660` & `Universal Mach-O`, `x86` / `x86_64` / `ARM64` / `MIPS` `ELF`, stripped `Go` & `Rust` implants, `JVM` archives | Decompiled capability profiles, reconstructed configurations, MITRE ATT&CK mapping anchored to verified code addresses |
| **Weaponized Installers, Documents & Scripts** | `MSI` / `CAB` packages, malicious `OOXML` / `OLE` macro documents, weaponized `PDF` & `LNK` containers, multi-layer obfuscated script & steganographic loaders | Deobfuscated execution chains, in-memory inner payload recovery, delivery infrastructure indicators |
| **Phishing, Biometric & TDS Networks** | Credential & payment-card harvesters, real-time biometric video/selfie traps, cloaked traffic-distribution systems, impersonated institutional portals | Verified live evidence packages, CDN/SNI vs. dedicated IP separation matrices, upstream registrar/hoster takedown dossiers |
| **Standardized CTI Feeds & Advisories** | Global community threat sharing (`TLP:CLEAR`) & restricted institutional reporting (`TLP:AMBER` / `TLP:AMBER+STRICT`) | `OASIS STIX 2.1` bundles, `YARA` & `Suricata` rulesets, national CERT/CSIRT digests & SOC blocklists |

---

## ⚖️ Operational Comparison

| Capability / Risk Factor | Generic AI Chat / Wrapper | Conventional Dynamic Sandbox | **ph4ntom Vitrum (`v1.0.2`)** |
| :--- | :--- | :--- | :--- |
| **Corrupted Containers & Disk Images** | ❌ Fails to parse or truncates raw binary data | ⚠️ Frequently aborts during package installation | ✅ **In-memory static recovery of `ZIP/AES`, `DMG/HFS+/ISO9660`, `MSI` & tampered packages** |
| **Multi-Stage Crypters & Obfuscated Native Code** | ❌ Blind to encrypted stages; prone to false refusals | ⚠️ Bypassed by hardware checks, UI gates & sleep timers | ✅ **Deterministic cipher/micro-emulation unpacking + gated IDA Pro 9.5 escalation** |
| **Operational Stealth (*Adversary Tip-Off*)** | ⚠️ Uncontrolled external queries risk exposing interest | ❌ Live outbound C2 traffic alerts threat actors immediately | ✅ **Silent *in-vitro* isolation (`0` host instructions run, `0` C2 packets)** |
| **Factual Reliability & Hallucination Control** | ❌ Fabricates hashes, function names, and MITRE IDs | ➖ Surface behavioral logs without code-level root cause | ✅ **Deterministically & cryptographically verified claims; unverified claims blocked** |
| **Adversarial Binary Prompt-Injection Defense** | ❌ Susceptible to hidden instructions inside binary strings | ➖ Not applicable | ✅ **Hardened against embedded text & invisible Unicode lures** |
| **End-to-End CTI & Takedown Readiness** | ❌ Unstructured prose requiring manual analyst rework | ❌ No upstream attribution or collateral-damage filtering | ✅ **Turnkey `STIX 2.1`, opcode-anchored `YARA`, `Suricata` & filtered takedown packs** |
| **Air-Gapped / On-Premise Confidentiality** | ❌ Transmits sensitive artifacts to external cloud APIs | ⚠️ Heavy hypervisor footprint or cloud-dependent | ✅ **Full on-premise / air-gapped operation (`0` sample uploads, optional `0`-token mode)** |

---

## 📊 Verified Operational Track Record

> [!NOTE]
> **Live Public Telemetry:** Because platform operations run continuously across regional and global threat campaigns, static submission counts are intentionally omitted below — refer directly to the linked **[abuse.ch](https://abuse.ch/)** profiles for real-time, independently verifiable counters.

Although the **ph4ntom Vitrum** platform is closed-source, its analytical precision and real-world cyber threat intelligence impact are independently verifiable through public global repositories maintained by **[abuse.ch](https://abuse.ch/)** and documented upstream disruption campaigns conducted under **`@ph4ntom_rev`**:

- **World First-Seen FUD Malware Payloads Indexed — [MalwareBazaar (`user/49805`)](https://bazaar.abuse.ch/user/49805/):**  
  Zero-detection multi-stage implants and unpacked inner cores statically recovered prior to public antivirus coverage and validated for global AV/EDR signature deployment.
- **Verified C2 & Delivery Indicators — [ThreatFox (`user/53753`)](https://threatfox.abuse.ch/user/53753/):**  
  High-confidence command-and-control endpoints and staging infrastructure statically extracted from encrypted malware configurations across Windows, macOS, Linux, and Android threat families under strict anti-false-positive validation.
- **Active Malware Distribution Tracking — [URLhaus (`ph4ntom_rev`)](https://urlhaus.abuse.ch/browse/reporter/ph4ntom_rev/):**  
  Verified live payload-delivery endpoints identified and reported for global browser and network protection.
- **Continuous Upstream Infrastructure Disruption:**  
  Confirmed domain suspensions (`clientHold` / `serverHold`), PaaS takedowns, and physical C2/phishing server terminations executed in coordination with global registrars, hosting providers, and national CERT teams under strict pre-publication collateral filtering against false positives.

---

## 🧩 Open-Source Ecosystem

While **ph4ntom Vitrum** remains strictly proprietary, its standalone **IDA Pro 9.0–9.5** automation interface is published openly for the reverse-engineering community:

- **[ph4ntom-ida-bridge](https://github.com/ph4ntom-rev/ph4ntom-ida-bridge)** — Open-source Model Context Protocol (MCP) & REST automation interface for IDA Pro 9.x.

---

## 📩 Restricted Access & Institutional Inquiries

Access to **ph4ntom Vitrum** is provisioned on a strictly vetted, case-by-case basis to national and sectoral **CERT/CSIRT** organizations, financial and critical-infrastructure security teams, and established malware researchers upon verification of identity and institutional mandate.

For access inquiries, Threat Intelligence collaboration, or institutional demonstrations, please contact the project owner from an official corporate, government, or verifiable researcher address:

- **Email:** `owner@ph4ntom-rev.uz`
- **Website:** [ph4ntom-rev.uz](https://ph4ntom-rev.uz/)
