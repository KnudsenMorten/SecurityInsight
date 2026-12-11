What's new (framework WHATS-NEW-1) - Invardia's SHARED pieces, copied into SecurityInsight UNCHANGED.

Source: the Invardia repository, tools/whatsnew/, commit 97c7728f45b04dd5dda692b44158b087f89ab15c (origin/main, Invardia 1.0.1773)
(its tools/whatsnew/ last changed by 409853a92 "WHATSNEW-IMAGE-LABEL-1 review hardening: imageLabel only on a four-part version,
style-scanned" over b59b9a8da "WHATSNEW-IMAGE-LABEL-1: What's new shows an image-only release's imageLabel, never its
four-part version"; before: 3d5f82c70 "WHATS-NEW-SITE: the ONE What's new renderer ...").

This folder is the ONE place SecurityInsight keeps them:
  - whats-new.js + whats-new.css  the GUI renderer the web app serves (/lib/whatsnew/), themed only through --wn-*
                                  (wwwroot/css/whats-new-theme.css)
  - whats-new.d.ts                the renderer's types (not used by SecurityInsight, kept so the set stays whole)
  - whats-new.schema.json         the file format of whats-new/<version>.json and the 3a limits
  - ConvertTo-WhatsNewMarkdown.ps1  WHATSNEW.md for GitHub, and -Check = the release gate's conformance check
                                  (release/SI-WhatsNew.ps1 runs it)

NEVER edit a file here. A change SecurityInsight needs is proposed to Invardia; a new Invardia version is copied in whole
and the commit and hashes below are updated together. tests/pester/SIv3-WhatsNew.Tests.ps1 fails when a file differs
from these hashes (SHA-256 of the file with LF line ends):

92ea2e8e64b2061f9e0084da3f33f421f2216f9cca3bbf0755c63bf941ca8d53  ConvertTo-WhatsNewMarkdown.ps1
808733191fc1a3846d9de1f8aa0367f365b9fd33fbcee30027a29e6738821be4  whats-new.css
527accca8e8c39c2983760bf7364276c04571366b836e4ce13e274fd53e8efd6  whats-new.d.ts
b9376d2cf565c4c6a6f031ce0af50b0b884540984bd5698f6dc0355b9d37678d  whats-new.js
a51d11d6cc7237d53e638b41dddb99e305c5e61340b54e3070a24c89d4f0fe91  whats-new.schema.json
