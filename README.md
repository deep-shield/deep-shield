<div align="center">

<img width="100%" src="https://raw.githubusercontent.com/deep-shield/deep-shield/main/banner.svg" alt="EDS — anime to combat mode" />

<p>
  <b>Malware analysis enthusiast · Learning static + dynamic analysis · C/C++ and Python · Dream: Kaspersky Lab</b>
</p>

<img src="https://img.shields.io/badge/Malware--Analysis-111111?style=for-the-badge" />
<img src="https://img.shields.io/badge/Reverse--Engineering-0E7A3D?style=for-the-badge" />
<img src="https://img.shields.io/badge/Security%20Research-B7410E?style=for-the-badge" />
<img src="https://img.shields.io/badge/C/C%2B%2B-00599C?style=for-the-badge&logo=cplusplus&logoColor=white" />
<img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" />
<img src="https://img.shields.io/badge/AI%20%2F%20ML-9B8CFF?style=for-the-badge" />

<br/>

<a href="https://deep-shield.github.io/"><img src="https://img.shields.io/badge/Portfolio-000000?style=for-the-badge&logo=vercel&logoColor=white" /></a>
<a href="https://discord.com/users/1535582924085272658"><img src="https://img.shields.io/badge/Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" /></a>
<a href="https://github.com/deep-shield"><img src="https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white" /></a>

<br/>

![Profile views](https://komarev.com/ghpvc/?username=deep-shield&label=Profile%20views&color=4ADE80&style=flat-square)
<img src="https://github-readme-stats.vercel.app/api?username=deep-shield&theme=dark&hide_border=true&bg_color=0d1117&title_color=5CFF8A&text_color=c9d1d9&icon_color=5CFF8A" alt="GitHub stats" />
<img src="https://streak-stats.demolab.com?user=deep-shield&theme=dark" alt="Streak" />

<img src="https://github-profile-trophy.vercel.app/?username=deep-shield&theme=dark&no-bg=true&margin-w=4" alt="Profile trophies" />
<img src="https://github-readme-stats.vercel.app/api/top-langs/?username=deep-shield&theme=dark&hide_border=true&bg_color=0d1117&title_color=5CFF8A&text_color=c9d1d9&layout=compact" alt="Top languages" />

</div>

---

<h2 align="center">About</h2>

I'm a **malware analysis enthusiast and security learner**, just starting my journey in the field. I study static and dynamic analysis of malicious software, reverse engineering, vulnerability research and system protection — honestly, from the very beginning.

I like understanding the layer below the one I'm working on, whether that's the structure of an executable or how a program interacts with the system. Right now I'm building my skills with C/C++ and Python, and experimenting with local AI assistants on Ollama.

> **Open to** &nbsp;·&nbsp; Junior Malware Analysis roles &nbsp;·&nbsp; Internships &nbsp;·&nbsp; Reverse Engineering &nbsp;·&nbsp; Open-source collaboration

---

<h2 align="center">In Honor of Dr. Alan Solomon</h2>

> **Dr. Alan Solomon** — the pioneer who taught the world to dissect computer viruses at the code level.
> Creator of **Dr. Solomon's Anti-Virus Toolkit**, he laid the foundations of modern antivirus research.
> We stand on his shoulders.

---

<h2 align="center">Inspiration</h2>

> **Syed Muhammad Abdullah Masood** — his profile and portfolio inspired EDS.
> Respect to the original. This page is my own take, not a copy.

---

<h2 align="center">C++ Prototype</h2>

`analyze.cpp` — PE static analysis: sections, entropy, packer heuristic. Compiles with `g++ -std=c++17`.

```cpp
// analyze.cpp — просто смотрим на exe как на документ.
// Секции, энтропия, пакеры. Для самообучения, ничего боевого.
// Посвящается Dr. Alan Solomon — он первым показал, как вирусы вскрывают по коду.
//
// TODO: добавить разбор импортов и строк (ASCII + UTF-16).

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <fstream>
#include <iterator>
#include <vector>

// энтропия куска данных: 0..8, около 8 — обычно упаковано
static double entropy(const std::vector<uint8_t>& d, size_t off, size_t size) {
    size_t counts[256] = {};
    size_t n = 0;
    for (size_t i = 0; i < size && off + i < d.size(); ++i, ++n)
        ++counts[d[off + i]];
    if (!n) return 0.0;
    double e = 0.0;
    for (size_t c : counts) {
        if (!c) continue;
        double p = double(c) / n;
        e -= p * std::log2(p);
    }
    return e;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::printf("usage: analyze <sample.exe>\n");
        return 1;
    }

    std::ifstream f(argv[1], std::ios::binary);
    if (!f) { std::printf("[-] cannot open file\n"); return 1; }
    std::vector<uint8_t> d((std::istreambuf_iterator<char>(f)),
                            std::istreambuf_iterator<char>());

    // MZ -> PE
    if (d.size() < 0x40 || d[0] != 'M' || d[1] != 'Z') {
        std::printf("[-] not a PE file (no MZ header)\n");
        return 1;
    }
    auto u32 = [&](size_t o) {   // маленький читалка DWORD, чтобы не тащить windows.h
        return uint32_t(d[o]) | (uint32_t(d[o + 1]) << 8) |
               (uint32_t(d[o + 2]) << 16) | (uint32_t(d[o + 3]) << 24);
    };
    uint32_t pe = u32(0x3C);
    if (pe + 24 >= d.size() || std::memcmp(d.data() + pe, "PE\0\0", 4) != 0) {
        std::printf("[-] broken PE header\n");
        return 1;
    }

    uint16_t nSections = uint16_t(d[pe + 6]) | (uint16_t(d[pe + 7]) << 8);
    uint32_t entryRVA  = u32(pe + 24 + 16);
    uint16_t optSize   = uint16_t(d[pe + 20]) | (uint16_t(d[pe + 21]) << 8);
    std::printf("[*] PE parsed: %u sections, entry RVA = 0x%X\n", nSections, entryRVA);

    size_t secTable = pe + 24 + optSize;
    for (int i = 0; i < nSections; ++i) {
        size_t s = secTable + size_t(i) * 40;
        if (s + 40 > d.size()) break;   // файл обрезан — просто стоп

        char name[9] = {};
        std::memcpy(name, d.data() + s, 8);
        uint32_t rawSize = u32(s + 16);
        uint32_t rawPtr  = u32(s + 20);
        uint32_t vaddr   = u32(s + 12);

        double e = entropy(d, rawPtr, rawSize);
        std::printf("[*] %-8s RVA=0x%05X raw=%5u entropy=%.2f%s\n",
                    name, vaddr, rawSize, e,
                    e > 7.0 ? "  [!] high entropy — possible packer" : "");
    }
    std::printf("[+] analysis complete\n");
    return 0;
}
```

---

<h2 align="center">Live Terminal</h2>

<div align="center">

<img src="https://raw.githubusercontent.com/deep-shield/deep-shield/main/terminal.svg?v=2" alt="Analysis terminal" width="900"/>

</div>

---

<h2 align="center">Tech Stack</h2>

<div align="center">

**Languages**

<img src="https://skillicons.dev/icons?i=c,cpp,py&theme=dark" />

**Tools &amp; Platforms**

<img src="https://skillicons.dev/icons?i=git,github,linux,windows,vscode&theme=dark" />

**AI &amp; Development**

<img src="https://skillicons.dev/icons?i=py,pytorch,github&theme=dark" />

</div>

---

<h2 align="center">Highlights</h2>

<div align="center">

| **Achievement** | **Detail** |
|---|---|
| **Currently learning** | Static/dynamic analysis and reversing — from the very beginning |
| **Reverse engineering** | Executable analysis, vulnerability research, system protection |
| **Security tooling** | Custom C/C++ and Python utilities for analysis and defense |
| **AI-assisted development** | Local AI assistants and learning software built with Ollama |
| **Open source** | Public projects and releases on GitHub |

</div>

---

<h2 align="center">Current Focus</h2>

```yaml
eds:
  learning:
    - Static and dynamic malware analysis
    - Reverse engineering basics
    - Threat intelligence and incident response
    - Malware analysis history (Dr. Alan Solomon)
  building:
    - Malware analysis toolkit in C++/Python
    - Local AI security assistant
  exploring:
    - Sandbox analysis and behavioral detection
    - YARA rules and signature engineering
    - AI-assisted malware triage
  ask_me_about:
    - Static and dynamic analysis
    - Reverse engineering
    - Malware behavior and persistence
  career_goal: Kaspersky Lab
  open_to:
    - Junior Malware Analysis roles
    - Internships
    - Reverse Engineering roles
    - Open-source collaboration
```

---

<h2 align="center">Currently Learning</h2>

<div align="center">

<img src="https://progress-bar.dev/40?title=Static+Analysis" alt="Static Analysis 40%"/>
<img src="https://progress-bar.dev/25?title=Dynamic+Analysis" alt="Dynamic Analysis 25%"/>
<img src="https://progress-bar.dev/30?title=Reverse+Engineering" alt="Reverse Engineering 30%"/>
<img src="https://progress-bar.dev/15?title=YARA+Rules" alt="YARA Rules 15%"/>
<img src="https://progress-bar.dev/10?title=Malware+Triage" alt="Malware Triage 10%"/>

</div>

---

<h2 align="center">Roadmap</h2>

```mermaid
flowchart LR
    A["C/C++ + Python"] --> B["Static analysis"]
    B --> C["Dynamic analysis"]
    C --> D["Reverse engineering"]
    D --> E["YARA + sandbox"]
    E --> F["Kaspersky Lab"]
```

---

<h2 align="center">60 Ideas (all mine)</h2>

My own project ideas — security, reversing, C++, Python, AI. Not copied from anyone.

1. YARA rule generator from extracted strings
2. Hash lookup CLI for known samples
3. Import table diff tool between two PEs
4. Packer detector with entropy heatmap
5. Behavioral sandbox runner in Docker
6. C2 domain defanger CLI
7. YARA rule linter and formatter
8. PE overlay extractor
9. Resource extractor (icons, strings, bitmaps)
10. IMPHASH calculator for imports
11. Section permissions analyzer (RWX sections)
12. TLS callback finder
13. API hash resolver
14. Simple XOR string decryptor lab
15. Section entropy visualizer
16. PE header structure visualizer
17. Malware family clustering by imports
18. YARA rule matcher with GUI
19. AI sandbox report summarizer
20. AV alert log analyzer
21. Phishing URL defanger web tool
22. Suspicious script detector (PowerShell/VBS)
23. Office macro analyzer
24. C++ reversing practice challenges
25. Safe buffer overflow teaching lab
26. Stack canary visualizer
27. ASLR research notes (defensive)
28. Shellcode scanner with EICAR test only
29. YARA rule pack for common trojans
30. Sigma rule converter
31. MITRE ATT&CK mapper for samples
32. Threat intel feed aggregator
33. IOC extractor from logs
34. Offline domain reputation checker
35. Malware certificate signer verifier
36. Authenticode signature checker
37. PE timestamp analyzer
38. Import ordering anomaly detector
39. Section name anomaly detector
40. Entropy outlier detector
41. Packer identification database
42. UPX unpacking helper
43. API call logger for own test apps
44. Process hollowing detector (defensive)
45. Injection detector for own apps
46. YARA rule testing framework
47. Malware sample naming convention tool
48. Allow/deny hash set manager
49. AI-assisted YARA rule writer
50. AI decompilation explainer
51. Reverse engineering learning path generator
52. Secure C++ coding checklist linter
53. Safe format string vulnerability demo
54. Integer overflow detector for own code
55. Secure coding quiz generator
56. CTF-style reversing challenge pack
57. Malware analysis report template generator
58. Threat hunting query builder
59. Personal malware analysis journal app
60. Behavioral signature generator for own samples

---

<h2 align="center">Connect</h2>

<div align="center">
<a href="https://discord.com/users/1535582924085272658"><img src="https://img.shields.io/badge/Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" /></a>
<a href="https://github.com/deep-shield"><img src="https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white" /></a>
<a href="https://deep-shield.github.io/"><img src="https://img.shields.io/badge/Portfolio-000000?style=for-the-badge&logo=vercel&logoColor=white" /></a>

</div>

---

<div align="center">

<i>From malware analysis to reverse engineering to security tools, I like understanding the whole thing.</i>

<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=0:6EE7B7,50:10B981,100:065F46&height=120&section=footer" />

</div>
