# Local PyPI 套件下載工具

這個 repo 依照一份套件清單（allowlist），從 PyPI 下載套件與它們的相依套件，建立一個可以離線使用的 PyPI 鏡像站。
下載前會先做安全掃描：發現惡意套件就停止下載，已知漏洞只列在報告裡。
底層工具是 [uv](https://docs.astral.sh/uv/)（解相依、執行掃描）與 [bandersnatch](https://bandersnatch.readthedocs.io/)（鏡像 PyPI）。
名詞說明見 [GLOSSARY.md](GLOSSARY.md)。

## 給下載人員：操作步驟

以下指令都在 repo 根目錄執行。

### 0. 準備環境

**作業系統與硬體**

- Linux（x86_64 或 arm64）或 macOS（Intel 或 Apple Silicon）。Windows 請在 WSL2 的 Linux 裡操作。
- 硬碟：下載的套件可能有數十 GB（例如約 350 個套件的清單約 30 GB），另外預留約 5 GB 給 Docker image 與 Trivy 漏洞資料庫。
- 不需要另外安裝 Python：uv 會自動下載它需要的 Python。

**要安裝的工具**

| 工具 | 用途 | macOS 安裝 | Linux 安裝 |
|---|---|---|---|
| git、make、curl | 取得 repo、執行指令 | `xcode-select --install` | Ubuntu/Debian：`sudo apt-get install -y git make curl`；RHEL/Rocky：`sudo dnf install -y git make curl` |
| Docker（含 Compose） | 下載、掃描報告、本機鏡像站都在 container 裡跑 | [Docker Desktop for Mac](https://docs.docker.com/desktop/setup/install/mac-install/) | [Docker Engine 安裝說明](https://docs.docker.com/engine/install/)，或官方腳本 `curl -fsSL https://get.docker.com \| sudo sh` |
| [uv](https://docs.astral.sh/uv/getting-started/installation/) | 解相依、執行安全掃描 | `curl -LsSf https://astral.sh/uv/install.sh \| sh` | `curl -LsSf https://astral.sh/uv/install.sh \| sh` |

Docker 補充說明：

- Docker Desktop 對員工 250 人以上或年營收 1000 萬美元以上的公司需要付費授權，請依貴公司規定選擇。
- Linux 安裝完 Docker 後，執行 `sudo usermod -aG docker $USER` 並重新登入，才能不加 `sudo` 執行 docker。
- Docker Desktop 與官方 Docker Engine 都內建 Compose，不需要另外安裝；舊版只有 `docker-compose` 指令也可以，Makefile 會自動判斷。

安裝 uv 之後，請開一個新的終端機視窗，讓 `uv` 指令生效。

**網路**

機器要能連到下列網址（有 proxy 時，請設定 `HTTPS_PROXY` 環境變數，以及 [Docker 的 proxy 設定](https://docs.docker.com/engine/daemon/proxy/)）：

| 網址 | 用途 |
|---|---|
| `pypi.org`、`files.pythonhosted.org` | 套件清單與套件檔案 |
| `api.osv.dev` | 惡意套件與漏洞查詢 |
| `registry-1.docker.io` | 下載 Docker image（bandersnatch、Trivy、nginx） |
| `mirror.gcr.io`、`ghcr.io` | Trivy 下載漏洞資料庫 |
| `astral.sh`、`github.com` | 安裝 uv、uv 下載 Python |

**檢查環境**

裝好之後，在 repo 根目錄執行：

```bash
make check-env
```

看到 `Environment OK` 就完成了；缺什麼會逐行列出 `MISSING:` 或 `UNREACHABLE:`，照上面的表補齊後再執行一次。

建議先把 image 拉下來，避免下載途中才去抓：

```bash
docker pull pypa/bandersnatch:8.3.0   # 版本跟 Makefile 的 BANDERSNATCH_IMAGE 一致
docker pull aquasec/trivy
docker pull nginx
```

### 1. 填寫套件清單

在 `bandersnatch/allow_list.in` 裡一行寫一個要下載的套件，可以加版本限制或 extras，`#` 開頭是註解：

```text
# 範例
pandas
requests>=2.31
acryl-datahub[teradata]
```

`bandersnatch/dependencies-base.txt` 是固定會一起下載的基本工具（pip、setuptools、wheel、pytz），一般不用改。

`bandersnatch/mirror_only.in` 放「只收進鏡像站、不解相依」的套件，一行一個 `name`（下載最新版）或 `name==version`。
用在目標 Python 沒有 wheel、只有原始碼（sdist）的套件：步驟 2 只接受 wheel，這種套件放在 `allow_list.in` 會解不出來。
放在這裡的套件一樣會被掃描、寫進 `mirror-requirements.txt`、列進 wheel 報告，但它們的相依不會被解析或檢查；使用者需要的相依請另外寫進 `allow_list.in`。

### 2. 解出完整相依清單

```bash
make build-dependencies PYTHON_VERSION=3.12
```

這一步會用 `uv pip compile --universal --python-version --only-binary :all:` 解出所有相依套件與版本，寫到 `bandersnatch/dependencies.txt`，並重新產生 `bandersnatch/bandersnatch.conf`。

**`PYTHON_VERSION` 必填，沒有預設值。**
填鏡像站使用者會用到的「最低」Python 版本，這個值請向需求方確認，不要自己猜。
例如使用者環境有 Python 3.11 和 3.12，就填 `3.11`；解出來的清單適用 3.11 以及更新的版本。
沒填時指令會直接報錯並停止，原本的 `dependencies.txt` 不會被刪掉。

這個版本跟執行指令的機器裝了哪一版 Python 無關，機器上也不用裝這個版本。

`--only-binary :all:` 表示只用 wheel 解，不會執行任何套件的建置程式碼（setup.py）。
代價是 resolver 為了找到有 wheel 的版本，可能悄悄退版或選到 pre-release（例如 `0.27.0rc1`），所以下面的版本檢查一定要做。
某個套件在 `PYTHON_VERSION` 完全沒有 wheel 時會解不出來，把它從 `allow_list.in` 移到 `mirror_only.in`。
`--universal` 只要求「某個平台」有 wheel，不保證使用者的平台有；步驟 4 的 wheel 報告會列出這種情況。
加上 `--universal` 之後，解出來的清單適用所有作業系統（例如只有 Linux 需要的套件會標上 `; sys_platform == 'linux'`）。
所以同一份 `allow_list.in` 加上同一個 `PYTHON_VERSION`，不論在 macOS 或 Linux、在誰的機器上解，結果都一樣。

填錯的後果是 resolver 不會報錯，而是悄悄選到很舊的套件版本：

- 填得比實際更舊：新版套件常常已經不支援舊 Python，resolver 只好退回還支援的舊版。
- 填得比實際更新：太新的 Python 可能還沒有現成的 wheel，resolver 只好退回有 wheel 的舊版或 pre-release。

所以解完請打開 `bandersnatch/dependencies.txt`，確認 `allow_list.in` 裡列的主要套件，版本跟 PyPI 上的最新版差距合理，也沒有鎖到 pre-release（版本號帶 `rc`、`b`、`a`、`dev`）。
解不出來（版本衝突）時，調整 `allow_list.in` 的版本限制後重跑。

### 3. 先看掃描報告（建議）

```bash
make report
```

這一步不會下載套件，只會產生兩個檔案：

- `bandersnatch/vuln-report.md`：報告，包含惡意套件、osv.dev 與 Trivy 查到的漏洞，以及每個套件的授權與風險類別
- `bandersnatch/sbom.cdx.json`：CycloneDX 格式的 SBOM，列出所有會下載的套件版本與授權

### 4. 下載

```bash
make download PYTHONS="3.11 3.12" PLATFORM=x86_64-manylinux_2_28
```

`PYTHONS` 和 `PLATFORM` 都必填、沒有預設值，請向需求方確認使用者的環境：

- `PYTHONS`：使用者會用來安裝的所有 Python 版本，用空白隔開，例如 `"3.11 3.12"`。
- `PLATFORM`：使用者機器的平台，寫成 uv 的格式。常見值：`x86_64-manylinux_2_28`（x86_64 Linux、glibc 2.28 以上，例如 RHEL 8、Ubuntu 20.04 以上）、`x86_64-manylinux_2_17`（glibc 2.17 以上，例如 CentOS 7）、`aarch64-manylinux_2_28`（ARM Linux）。完整清單見 `uv help pip compile` 的 `--python-platform`。

可以在終端機直接執行，也可以放背景跑並把輸出存成 log，例如 `make download PYTHONS="3.11 3.12" PLATFORM=x86_64-manylinux_2_28 > download.log 2>&1`。
`make download` 依序做三件事：

1. 安全掃描：發現惡意套件或掃描出錯就停止，不會下載。
2. 檢查 wheel：對 `PYTHONS` 的每個版本，列出哪些鎖定版本在 `PLATFORM` 上沒有現成的 wheel，寫到 `bandersnatch/wheel-report.md`。這些套件使用者只能從原始碼編譯安裝（需要編譯器，可能失敗）。這一步只回報，不會擋下載。
3. 下載：套件存放在 `nginx/data/pypi/`。

只想先看 wheel 檢查結果、不下載，可以執行 `make check-wheels PYTHONS="3.11 3.12" PLATFORM=x86_64-manylinux_2_28`。
清單大的時候可能要下載數十 GB、花上數小時；中斷後再執行一次 `make download` 會接續下載。

執行結果怎麼判斷：

| 結果 | 意思 | 要做什麼 |
|---|---|---|
| `Scan passed: no malicious packages.`，接著開始下載 | 正常 | 等下載完成 |
| `MALICIOUS PACKAGES FOUND - download aborted:` | 清單裡有已知惡意套件，下載沒有開始 | 停下來，把 `bandersnatch/vuln-report.md` 交回給需求方，不要自行跳過掃描 |
| `scan: ...` 錯誤訊息 | 掃描本身失敗，通常是網路或 PyPI 暫時無法連線 | 確認網路後重跑；同一個錯誤持續出現就回報 |
| `warning: xxx==1.2.3 has no mirrorable files` | 這個鎖定版本沒有 Linux 可用的檔案，鏡像站裡會缺這版 | 下載仍會進行，請把這行一起回報 |
| `no wheel for Python 3.x: xxx==1.2.3` | 這個版本在該 Python 上沒有 wheel，使用者要從原始碼編譯 | 下載仍會進行，`wheel-report.md` 一起交回 |

`make download SKIP_SCAN=1` 可以跳過掃描，只能在需求方明確同意時使用。

### 5. 檢查並交付

啟動本機的鏡像站，試著從裡面取一個套件：

```bash
make nginx-start
uvx pip download --no-deps --index-url http://localhost:8081/simple/ pip -d /tmp/check   # 透過 uv 執行 pip，不用另外裝 Python
make nginx-stop
```

要交回的東西：

- `nginx/data/pypi/` 整個目錄（下載的套件與索引）
- `bandersnatch/vuln-report.md` 與 `bandersnatch/sbom.cdx.json`
- `bandersnatch/wheel-report.md`（哪些套件在哪個 Python 版本要從原始碼編譯）
- `bandersnatch/dependencies.txt` 與 `bandersnatch/mirror-requirements.txt`（實際下載了哪些版本）

## 下載範圍

每個套件會下載兩組版本：

- `dependencies.txt` 鎖定的版本（`==` 後面那版），保證照清單安裝一定裝得到
- `mirror_only.in` 裡的套件：寫 `==` 的就是那一版，沒寫的是最新版；不保證相依齊全
- PyPI 上最新的 `keep` 版，`keep` 設在 `bandersnatch/build_bandersnatch_conf.sh` 的 `[latest_release]`（目前是 1）

Windows、macOS、FreeBSD 與 Python 3.6 以前的檔案不下載（`[blocklist] platforms`）；sdist（原始碼套件）一定會下載。
實際要下載的版本由掃描步驟寫到 `bandersnatch/mirror-requirements.txt`，bandersnatch 只下載這份清單裡的版本，所以掃描範圍跟下載內容完全一致。

## 安全掃描細節

- 惡意套件來自 [osv.dev](https://osv.dev) 的 `MAL-*` 公告；發現任何一個，或掃描本身出錯，都會停止下載。
- 已知漏洞寫進報告，不會擋下載。報告有兩張漏洞表：osv.dev 查到的（含修正版本與別名），以及 Trivy 查到的；Trivy 的資料庫可能比 osv.dev 晚收錄，所以兩張都要看。CVE 嚴重度與授權分類由 Trivy 讀 SBOM 產生（預設在 Docker 裡跑；本機有 Trivy 可以用 `make report TRIVY=trivy`）。
- 授權資訊取自 PyPI 的套件 metadata。
- 發現惡意套件時 `make report` 一樣會寫出報告，但結束狀態是失敗。
- 掃描透過 `uv` 取得 `packaging` 套件；不想用 uv，可以在已安裝 `packaging` 的 Python 下執行 `make scan PYTHON=python3`。

選版本的規則跟 bandersnatch 一樣：依 PEP 440 版本排序，pre-release 與 yanked 版本都算，PyPI 標示的目前版本一定會收；先套用平台排除，檔案全被排除的版本會跳過。
掃描程式只支援 `windows`、`macos`、`freebsd`、`pyX.Y` 這幾種 platform 設定，出現其他設定會直接停止。

## 維護既有鏡像站

**清掉不再需要的舊版本。**
每次同步都會依 `mirror-requirements.txt` 重寫套件索引，沒被選到的版本會從索引消失、pip 裝不到，但檔案還留在硬碟上。
要回收空間：

```bash
make download          # 先用目前的設定同步一次
make prune             # 只列出會刪除的檔案，不會刪
make prune CONFIRM=1   # 確認清單沒問題後才真的刪除
```

`make prune` 需要同步時存下的 JSON metadata（`bandersnatch.conf` 的 `json = true`），所以第一次開啟這個設定後，要先完整跑完一次 `make download` 才能清理。
刪除前請確認沒有其他專案還在使用那些舊版本。

**全部清空。**
`make clean-packages` 會刪掉 `nginx/data/` 底下所有已下載的套件，無法復原。

## 參考資料

- https://docs.astral.sh/uv/pip/compile/
- https://bandersnatch.readthedocs.io/en/latest/filtering_configuration.html
- https://github.com/benjaminsingleton/bandersnatch-docker
