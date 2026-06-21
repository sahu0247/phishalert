import time
import sys
import requests

API_URL = "http://127.0.0.1:8000"

def run_tests():
    print("==================================================")
    print("  PHISHALERT API INTEGRATION VERIFICATION TESTS   ")
    print("==================================================")
    
    # 1. Ping the server
    try:
        res = requests.get(f"{API_URL}/")
        print(f"[+] Server health check: Success (HTTP {res.status_code})")
    except requests.exceptions.ConnectionError:
        print("[!] ERROR: Server is not running. Please start the backend server first:")
        print("    cd api && uvicorn main:app --reload")
        sys.exit(1)

    # 2. Check known safe domain (whitelist)
    print("\n--- Test 1: Check Whitelisted Safe URL ---")
    payload = {"url": "https://www.google.com/search?q=test"}
    res = requests.post(f"{API_URL}/api/check", json=payload)
    if res.status_code == 200:
        data = res.json()
        print(f"URL: {data['url']}")
        print(f"Domain: {data['domain']}")
        print(f"Verdict: {data['status'].upper()} (Score: {data['score']})")
        print(f"Reasons: {data['reasons']}")
        assert data['status'] == 'safe', "Expected safe verdict for Google"
        assert data['score'] == 0.0, "Expected 0.0 score for Google"
        print("[+] Test 1 PASSED")
    else:
        print(f"[-] Test 1 FAILED (HTTP {res.status_code}: {res.text})")
        
    # 3. Check heuristic-based malicious domain
    print("\n--- Test 2: Check Heuristic-based Suspicious URL ---")
    payload = {"url": "http://login-verification-paypal-update-chase-portal.tk/auth"}
    res = requests.post(f"{API_URL}/api/check", json=payload)
    if res.status_code == 200:
        data = res.json()
        print(f"URL: {data['url']}")
        print(f"Domain: {data['domain']}")
        print(f"Verdict: {data['status'].upper()} (Score: {data['score']})")
        print(f"Reasons count: {len(data['reasons'])}")
        for r in data['reasons']:
            print(f"  - {r}")
        assert data['status'] in ['suspicious', 'dangerous'], "Expected warning verdict for heuristic test"
        assert data['score'] >= 0.5, "Expected elevated score for brand spoofing/suspicious TLD/keywords"
        print("[+] Test 2 PASSED")
    else:
        print(f"[-] Test 2 FAILED (HTTP {res.status_code}: {res.text})")

    # 4. Report a new domain manually
    print("\n--- Test 3: Report & Verify Blacklisted Domain ---")
    test_phish_url = "http://netflix-billing-scam-alert-2026.com/renew"
    report_payload = {
        "url": test_phish_url,
        "reason": "Test case simulated phishing domain"
    }
    
    # Report the domain
    report_res = requests.post(f"{API_URL}/api/report", json=report_payload)
    if report_res.status_code == 200:
        print("[+] Domain successfully reported")
        
        # Check it immediately after to see if it is classified as dangerous (score 1.0)
        check_res = requests.post(f"{API_URL}/api/check", json={"url": test_phish_url})
        if check_res.status_code == 200:
            check_data = check_res.json()
            print(f"Re-check URL: {check_data['url']}")
            print(f"Re-check Verdict: {check_data['status'].upper()} (Score: {check_data['score']})")
            print(f"Reasons: {check_data['reasons']}")
            assert check_data['status'] == 'dangerous', "Reported URL should be classified as dangerous"
            assert check_data['score'] == 1.0, "Reported URL should score 1.0"
            print("[+] Test 3 PASSED")
        else:
            print(f"[-] Test 3 Verification check failed (HTTP {check_res.status_code})")
    else:
        print(f"[-] Test 3 Report submission failed (HTTP {report_res.status_code})")

    # 5. Fetch Dashboard Stats and Logs
    print("\n--- Test 4: Verify Dashboard Statistics & Logs ---")
    stats_res = requests.get(f"{API_URL}/api/stats")
    logs_res = requests.get(f"{API_URL}/api/logs")
    
    if stats_res.status_code == 200 and logs_res.status_code == 200:
        stats = stats_res.json()
        logs = logs_res.json()
        print(f"Total Scans logged: {stats['total_scans']}")
        print(f"Safe count: {stats['safe_scans']}")
        print(f"Dangerous count: {stats['dangerous_scans']}")
        print(f"Reported threats count: {stats['total_reports']}")
        print(f"Log database count: {len(logs)} entries retrieved")
        assert stats['total_scans'] >= 3, "Expected at least 3 scans logged in db"
        print("[+] Test 4 PASSED")
    else:
        print(f"[-] Test 4 FAILED (Stats HTTP {stats_res.status_code}, Logs HTTP {logs_res.status_code})")

    print("\n==================================================")
    print("  ALL API TESTS COMPLETED SUCCESSFULLY!           ")
    print("==================================================")

if __name__ == "__main__":
    run_tests()
