#!/usr/bin/env bash
set -Eeuo pipefail
browser="$(command -v google-chrome || command -v chromium || command -v chromium-browser)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
python3 - "$tmp" <<'PY'
from pathlib import Path
import re,sys
root=Path.cwd()
tmp=Path(sys.argv[1])
style='\n'.join(re.findall(r'<style[^>]*>([\s\S]*?)</style>',(root/'app/index.html').read_text()))
style+='\n'+(root/'app/mobile.css').read_text()+'\n'+(root/'app/command-centre.css').read_text()
script=(root/'app/netsec-server-health.js').read_text()
fixture=(root/'tests/fixtures/health-browser.js').read_text()
(tmp/'health.html').write_text('<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><style>'+style+'</style><main id="hub-tab-health" class="hub-tab main"></main>'+''.join('<section hidden id="hub-tab-'+t+'"></section>' for t in ['command','services','defense','investigate','jimmy'])+'<script>'+fixture+'</script><script>'+script+'</script>')
(tmp/'index.html').write_text('''<!doctype html><body><pre id="result">PENDING</pre><iframe id="phone" width="375" height="820" src="health.html"></iframe><iframe id="desktop" width="1200" height="900" src="health.html"></iframe><script>const states={};window.addEventListener('message',e=>{if(e.source===document.getElementById('phone').contentWindow)states.phone=e.data;else if(e.source===document.getElementById('desktop').contentWindow)states.desktop=e.data;document.getElementById('result').textContent=JSON.stringify(states);if(states.phone==='PASS'&&states.desktop==='PASS')document.getElementById('result').textContent='HEALTH_BROWSER_PASS';});</script>''')
PY
"$browser" --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --allow-file-access-from-files --window-size=1440,1000 --virtual-time-budget=5000 --dump-dom "file://$tmp/index.html" > "$tmp/result.html" 2> "$tmp/browser.log" || { cat "$tmp/browser.log"; exit 1; }
if ! grep -q '<pre id="result">HEALTH_BROWSER_PASS</pre>' "$tmp/result.html"; then
 cat "$tmp/result.html" "$tmp/browser.log"; exit 1
fi
echo 'Infrastructure browser smoke PASS (375px mobile and 1200px desktop; sample data, chart points, expansion, refresh retention, layout)'
