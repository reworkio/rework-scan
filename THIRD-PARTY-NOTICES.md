# Third-party notices

rework-scan includes material from the project below, used under the license
reproduced with it.

## gitleaks

The provider rules and allowlists in `src/rules/gitleaks.json` are derived
from the rule configuration of [gitleaks](https://github.com/gitleaks/gitleaks)
v8.30.1: the file `config/gitleaks.toml` at commit
`83d9cd684c87d95d656c1458ef04895a7f1cbd8e`, SHA-256
`e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf`. The
regular expressions are translated from Go's syntax to JavaScript's. Rules
that cannot be translated exactly are left out, and each one is listed with
the reason in the `excluded` field of that file. Two rules are changed so
that they cannot stall in JavaScript, and each one is listed with the reason
in the `rewritten` field.

gitleaks is distributed under the MIT License:

```text
MIT License

Copyright (c) 2019 Zachary Rice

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
