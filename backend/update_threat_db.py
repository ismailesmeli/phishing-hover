"""OpenPhish ve URLhaus canlı tehdit akışlarını indirip data/threat_intel.db'yi günceller."""

from pathlib import Path
import sys

PROJE_KOKU = Path(__file__).resolve().parent.parent
if str(PROJE_KOKU) not in sys.path:
    sys.path.insert(0, str(PROJE_KOKU))

from backend.security_checks import ThreatIntelStore


if __name__ == "__main__":
    store = ThreatIntelStore()
    print("Canlı tehdit akışları (OpenPhish + Phishing.Database + URLhaus) indiriliyor...")
    ozet = store.sync_live_feeds()
    print(f"Yerel havuzdan aktarılan   : {ozet['local_pool']}")
    print(f"OpenPhish kayıt sayısı     : {ozet['openphish']}")
    print(f"Phishing.Database (bugün)  : {ozet['phishing_db']}")
    print(f"URLhaus kayıt sayısı       : {ozet['urlhaus']}")
    print(f"Toplam tehdit kaydı        : {ozet['total_threats']}")
    if ozet["errors"]:
        print("Uyarılar:", ozet["errors"])
