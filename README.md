# Local PyPI 套件下載工具

這個 repo 依照一份套件清單（allowlist），從 PyPI 下載套件與它們的相依套件，建立一個可以離線使用的 PyPI 鏡像站。
下載前會先做安全掃描：發現惡意套件就停止下載，已知漏洞只列在報告裡。
底層工具是 [pip-tools](https://github.com/jazzband/pip-tools)（解相依）與 [bandersnatch](https://bandersnatch.readthedocs.io/)（鏡像 PyPI）。
名詞說明見 [GLOSSARY.md](GLOSSARY.md)。

## 給下載人員：操作步驟

以下指令都在 repo 根目錄執行。

### 0. 準備環境

需要 Linux 或 macOS，並安裝：

- `make`、`git`
- Docker（下載、報告、清理都在 container 裡跑），並確認 `docker run hello-world` 可以執行
- `docker-compose` 獨立指令（啟動本機鏡像站用），確認 `docker-compose version` 可以執行；只有 `docker compose` plugin 不夠
- [uv](https://docs.astral.sh/uv/)：執行安全掃描（`curl -LsSf https://astral.sh/uv/install.sh | sh`）
- pip-tools：解相依（`pipx install pip-tools`，或 macOS 用 `brew install pip-tools`）

先把要用的 image 拉下來：

```bash
docker pull pypa/bandersnatch
docker pull aquasec/trivy
docker pull nginx
```

機器要能連到 `pypi.org`、`files.pythonhosted.org`、`api.osv.dev`，以及 Trivy 下載漏洞資料庫用的 `ghcr.io`。

### 1. 填寫套件清單

在 `bandersnatch/allow_list.in` 裡一行寫一個要下載的套件，可以加版本限制或 extras，`#` 開頭是註解：

```text
# 範例
pandas
requests>=2.31
acryl-datahub[teradata]
```

`bandersnatch/dependencies-base.txt` 是固定會一起下載的基本工具（pip、setuptools、wheel、pytz），一般不用改。

### 2. 解出完整相依清單

```bash
make build-dependencies
```

這一步會用 pip-compile 解出所有相依套件與版本，寫到 `bandersnatch/dependencies.txt`，並重新產生 `bandersnatch/bandersnatch.conf`。
請用跟目標環境相同的 Python 版本執行，因為 pip-compile 是依照執行它的 Python 版本與平台來挑相依版本。
解不出來（版本衝突）時，調整 `allow_list.in` 的版本限制後重跑。

### 3. 先看掃描報告（建議）

```bash
make report
```

這一步不會下載套件，只會產生兩個檔案：

- `bandersnatch/vuln-report.md`：報告，包含惡意套件、每個 CVE 與嚴重度，以及每個套件的授權與風險類別
- `bandersnatch/sbom.cdx.json`：CycloneDX 格式的 SBOM，列出所有會下載的套件版本與授權

### 4. 下載

```bash
make download
```

可以在終端機直接執行，也可以放背景跑並把輸出存成 log，例如 `make download > download.log 2>&1`。
`make download` 會先跑安全掃描，通過後才開始下載，套件存放在 `nginx/data/pypi/`。
清單大的時候可能要下載數十 GB、花上數小時；中斷後再執行一次 `make download` 會接續下載。

執行結果怎麼判斷：

| 結果 | 意思 | 要做什麼 |
|---|---|---|
| `Scan passed: no malicious packages.`，接著開始下載 | 正常 | 等下載完成 |
| `MALICIOUS PACKAGES FOUND - download aborted:` | 清單裡有已知惡意套件，下載沒有開始 | 停下來，把 `bandersnatch/vuln-report.md` 交回給需求方，不要自行跳過掃描 |
| `scan: ...` 錯誤訊息 | 掃描本身失敗，通常是網路或 PyPI 暫時無法連線 | 確認網路後重跑；同一個錯誤持續出現就回報 |
| `warning: xxx==1.2.3 has no mirrorable files` | 這個鎖定版本沒有 Linux 可用的檔案，鏡像站裡會缺這版 | 下載仍會進行，請把這行一起回報 |

`make download SKIP_SCAN=1` 可以跳過掃描，只能在需求方明確同意時使用。
也不要用 `downdoad-single.sh`：它用另一份設定直接下載，不經過安全掃描。

### 5. 檢查並交付

啟動本機的鏡像站，試著從裡面取一個套件：

```bash
make nginx-start
pip download --no-deps --index-url http://localhost:8081/simple/ pip -d /tmp/check
make nginx-stop
```

要交回的東西：

- `nginx/data/pypi/` 整個目錄（下載的套件與索引）
- `bandersnatch/vuln-report.md` 與 `bandersnatch/sbom.cdx.json`
- `bandersnatch/dependencies.txt` 與 `bandersnatch/mirror-requirements.txt`（實際下載了哪些版本）

## 下載範圍

每個套件會下載兩組版本：

- `dependencies.txt` 鎖定的版本（`==` 後面那版），保證照清單安裝一定裝得到
- PyPI 上最新的 `keep` 版，`keep` 設在 `bandersnatch/build_bandersnatch_conf.sh` 的 `[latest_release]`（目前是 1）

Windows、macOS、FreeBSD 與 Python 3.6 以前的檔案不下載（`[blocklist] platforms`）；sdist（原始碼套件）一定會下載。
實際要下載的版本由掃描步驟寫到 `bandersnatch/mirror-requirements.txt`，bandersnatch 只下載這份清單裡的版本，所以掃描範圍跟下載內容完全一致。

## 安全掃描細節

- 惡意套件來自 [osv.dev](https://osv.dev) 的 `MAL-*` 公告；發現任何一個，或掃描本身出錯，都會停止下載。
- 已知漏洞只計數、寫進報告，不會擋下載。CVE 與授權分類由 Trivy 讀 SBOM 產生（預設在 Docker 裡跑；本機有 Trivy 可以用 `make report TRIVY=trivy`）。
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

- https://github.com/jazzband/pip-tools
- https://bandersnatch.readthedocs.io/en/latest/filtering_configuration.html
- https://github.com/benjaminsingleton/bandersnatch-docker
