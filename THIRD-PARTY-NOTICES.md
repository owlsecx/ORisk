# Third-Party Notices — ORisk

This tool is distributed as a single pre-built executable. It bundles the
third-party components listed below. Each component remains the property of
its respective copyright holders and is used under its own license, whose
full text is reproduced in this file.

**Owlsec LLC's own source code is the copyright of Owlsec LLC, all rights reserved until published, and is not covered by any of
the licenses below.** Those licenses apply only to the third-party components
named here.

- Tool binary: `ORisk`
- SHA-256: `3cbfb7665681c6fef7fc2aeda8254aad67d9e16084a91b617d0a0d4c81d64632`
- Bundled interpreter: CPython 3.11 (PSF License)
- Generated: 2026-11-24
- Machine-readable inventory: see `SBOM.cdx.json` in this repository

## Components

| Component | Version | License |
|---|---|---|
| dbus-python | 1.3.2 | Expat (MIT/X11) |
| pyyaml | 6.0 | MIT |
| CPython | 3.11 | PSF-2.0 |
| Python standard library | 3.11 | PSF-2.0 |

Shared system libraries from Debian (for example `libssl`, `libz`, `libbz2`) are bundled unmodified by PyInstaller and are governed by their own licenses as shipped by the Debian project. The exact versions are listed in `SBOM.cdx.json`.

---

## Full license texts

### dbus-python 1.3.2

- Project: http://www.freedesktop.org/wiki/Software/DBusBindings/#python
- Declared license: Expat (MIT/X11)

<details>
<summary><code>COPYING</code></summary>

```text
This project's licensing is REUSE-compliant <https://reuse.software/>.
See individual files for full details of copyright and licensing,
and see LICENSES/*.txt for the license text.

As of version 0.82.4, dbus-python itself is released under the following
permissive non-copyleft license (the same one that was proposed for
D-Bus core but wasn't achieved):

	Permission is hereby granted, free of charge, to any person
	obtaining a copy of this software and associated documentation
	files (the "Software"), to deal in the Software without
	restriction, including without limitation the rights to use, copy,
	modify, merge, publish, distribute, sublicense, and/or sell copies
	of the Software, and to permit persons to whom the Software is
	furnished to do so, subject to the following conditions:

	The above copyright notice and this permission notice shall be
	included in all copies or substantial portions of the Software.

	THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
	EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
	MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
	NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
	HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
	WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
	OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
	DEALINGS IN THE SOFTWARE.

Copyright holders and licensing are indicated in the source files.

The dbus-gmain/ subdirectory is under a different license: see
dbus-gmain/COPYING for details.
```

</details>

### pyyaml 6.0

- Author: Kirill Simonov
- Project: https://pyyaml.org/
- Declared license: MIT

<details>
<summary><code>LICENSE</code></summary>

```text
Copyright (c) 2017-2021 Ingy döt Net
Copyright (c) 2006-2016 Kirill Simonov

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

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

</details>

---

## Python Software Foundation License

The bundled CPython interpreter and standard library are distributed under the PSF License Agreement: <https://docs.python.org/3/license.html>
