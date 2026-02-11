# /// script
# dependencies = [
#   "requests",
#   "beautifulsoup4",
# ]
# ///

import csv
import time
import logging
import requests
from datetime import datetime
from bs4 import BeautifulSoup

# ログ設定
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class RedHatErrataScraper:
    def __init__(self):
        self.base_url = "https://access.redhat.com"
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
        }

    def get_advisory_list(self):
        """discoveries.txtからAdvisory IDのリストを読み込む"""
        advisories = []
        file_path = "discoveries.txt"
        logging.info(f"{file_path} からリストを読み込んでいます...")
        
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        advisories.append(line)
            logging.info(f"{len(advisories)} 件のAdvisoryを読み込みました。")
        except FileNotFoundError:
            logging.error(f"{file_path} が見つかりません。")
        except Exception as e:
            logging.error(f"ファイル読み込みエラー: {e}")
        
        return advisories

    def get_errata_details(self, advisory_id):
        """Requestsを使用して詳細ページの情報を取得する"""
        url = f"{self.base_url}/errata/{advisory_id}"
        logging.info(f"詳細取得中: {advisory_id}")
        
        try:
            response = requests.get(url, headers=self.headers, timeout=10)
            if response.status_code != 200:
                logging.warning(f"ページ取得失敗 ({response.status_code}): {url}")
                return None
            
            soup = BeautifulSoup(response.content, "html.parser")
            
            # データの抽出用辞書
            data = {
                "Advisory": advisory_id,
                "Issued": "",
                "Combined_Text": "",
                "CVEs": ""
            }

            # --- 各フィールドの抽出ロジック ---
            # サイトのHTML構造に依存するため、構造が変わると修正が必要です。
            # 一般的なRed Hat Errataページの構造（dl/dt/dd または h2/div）を想定して抽出します。

            # 1. Issued Date / Updated Date
            # ページによってはIssuedがなくUpdatedのみの場合や、タグ構造が異なる場合があるため
            # 複数のパターンで検索します。
            raw_date = None
            
            # 検索するラベルとタグの候補 (Issuedを優先)
            search_targets = [
                ("Issued:", ["dt", "th", "div", "span", "strong"]),
                ("Updated:", ["dt", "th", "div", "span", "strong"])
            ]

            for label, tags in search_targets:
                # ラベルを含む要素を検索
                element = soup.find(tags, string=lambda t: t and label in t)
                if element:
                    # 値を持つ要素を探す (次の兄弟要素)
                    value_element = element.find_next_sibling(["dd", "td", "div", "span"])
                    if value_element:
                        text = value_element.get_text(strip=True)
                        # 日付らしい文字列（数字を含む）か確認
                        if text and any(c.isdigit() for c in text):
                            raw_date = text
                            break
            
            if raw_date:
                try:
                    # yyyy-mm-dd形式に整形
                    dt_obj = datetime.strptime(raw_date, "%Y-%m-%d")
                    data["Issued"] = dt_obj.strftime("%Y-%m-%d")
                except ValueError:
                    data["Issued"] = raw_date

            # 2. 詳細テキストの結合 (Synopsis ～ References)
            # 取得対象のセクション名
            target_sections = [
                "Synopsis", "Type/Severity", "Topic", "Description", 
                "Solution", "Affected Products", "Fixes", "CVEs", "References"
            ]
            
            combined_parts = []
            cve_list = []

            # コンテンツエリアを取得 (通常は main または specific div)
            content_area = soup.find("div", {"id": "main-content"}) or soup.body

            for section in target_sections:
                section_text = ""
                
                # ヘッダーを探す (h2, h3, dt など)
                header = content_area.find(lambda tag: tag.name in ["h2", "h3", "dt"] and section in tag.get_text())
                
                if header:
                    # ヘッダーの次の要素から次のヘッダーまでを取得する簡易ロジック
                    content = []
                    curr = header.next_sibling
                    while curr:
                        if curr.name in ["h2", "h3", "dt"] and curr.get_text(strip=True) in target_sections:
                            break # 次のセクションに到達したら終了
                        
                        if curr.name: # タグの場合
                            text = curr.get_text(strip=True)
                            if text:
                                content.append(text)
                                
                                # CVEの抽出 (CVEsセクションの場合)
                                if section == "CVEs":
                                    # リンクテキストなどからCVE-xxxx-xxxxを探す
                                    cves = curr.find_all(string=lambda t: "CVE-" in t if t else False)
                                    for cve in cves:
                                        if "CVE-" in cve:
                                            # 単純な文字列マッチング（必要に応じて正規表現で厳密化可能）
                                            import re
                                            found = re.findall(r"CVE-\d{4}-\d+", cve)
                                            cve_list.extend(found)

                        curr = curr.next_sibling
                    
                    section_text = f"[{section}]\n" + "\n".join(content)
                    combined_parts.append(section_text)

            data["Combined_Text"] = "\n\n".join(combined_parts)
            
            # CVEリストの重複排除と結合
            data["CVEs"] = ",".join(sorted(list(set(cve_list))))

            return data

        except Exception as e:
            logging.error(f"詳細取得エラー {advisory_id}: {e}")
            return None

    def run(self, output_file="rhel_errata.csv"):
        # 1. リスト取得
        advisories = self.get_advisory_list()
        if not advisories:
            logging.warning("Advisoryが見つかりませんでした。終了します。")
            return

        # 2. 詳細取得とCSV書き込み
        with open(output_file, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            # ヘッダー
            writer.writerow(["Advisory", "Issued", "Details (Synopsis-References)", "CVEs"])

            for i, advisory_id in enumerate(advisories):
                details = self.get_errata_details(advisory_id)
                
                if details:
                    writer.writerow([
                        details["Advisory"],
                        details["Issued"],
                        details["Combined_Text"],
                        details["CVEs"]
                    ])
                
                # サーバー負荷軽減のための待機
                time.sleep(1)
                
                # 進捗表示
                if (i + 1) % 10 == 0:
                    logging.info(f"{i + 1}/{len(advisories)} 完了")

        logging.info(f"処理完了。{output_file} に保存しました。")

if __name__ == "__main__":
    scraper = RedHatErrataScraper()
    scraper.run()
