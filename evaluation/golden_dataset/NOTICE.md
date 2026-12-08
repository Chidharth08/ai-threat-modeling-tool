# Third-party notices

The golden dataset contains material derived from the sources below. Attribution and terms for
each source are summarised in [LICENSES.md](LICENSES.md).

## OWASP Threat Model Library

`systems/web_ephemeral_browser/` derives its design and threat text from
`ephemeral-browser-isolation-threat-model.json` in
<https://github.com/OWASP/www-project-threat-model-library>.

```text
MIT License

Copyright (c) 2025 Threat Model Library Team

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## OWASP Threat Model Cookbook

The data flow diagram in `systems/mobile_appyness/` derives from the `app-y-ness` pytm model in
<https://github.com/OWASP/threat-model-cookbook>, whose models are licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The design prose and threats were
written for this dataset.

## MITRE ATT&CK

`reference/attack_ids.json` and the ATT&CK technique IDs in the golden files come from
<https://github.com/mitre-attack/attack-stix-data>.

```text
License
-------
The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research,
development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce
MITRE's copyright designation and this license in any such copy.

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

Disclaimers
-----------
MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part
of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover
full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or
variations on existing techniques not documented by ATT&CK.

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE
ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT
THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR
FITNESS FOR A PARTICULAR PURPOSE.
```

## MITRE ATLAS

`reference/atlas_ids.json` and the ATLAS technique IDs come from
<https://github.com/mitre-atlas/atlas-data>, released under the
[Apache License 2.0](https://github.com/mitre-atlas/atlas-data/blob/main/LICENSE).
