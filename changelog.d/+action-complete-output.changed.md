The GitHub Action uploads SARIF only after a complete scan, because code scanning closes every alert an upload does not repeat. The new output `complete` says whether every stage worked.
