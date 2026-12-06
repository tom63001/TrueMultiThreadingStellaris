# Third-Party Notices

This project incorporates or interacts with the following third-party open-source components:

---

## Microsoft mimalloc

- **Location**: `mt/third_party/mimalloc/`
- **Upstream**: https://github.com/microsoft/mimalloc
- **License**: MIT License

```text
MIT License

Copyright (c) 2018-2025 Microsoft Corporation, Daan Leijen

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

---

## Optional External Tools (Not Bundled in Repository)

- **FFmpeg** (GPL/LGPL, https://ffmpeg.org/) & **OBS Studio** (GPLv2, https://obsproject.com/) are optionally invoked at runtime only if you use the standalone video comparison scripts under `video/`. Neither binary is distributed inside this Git repository or in the `stellaris_mt` DLL release package.
