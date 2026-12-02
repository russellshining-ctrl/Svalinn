"""Benign CLI acceptance. Usage: python tests/postwrite_e2e.py ABS_PATH_TO_SVALINN"""
import os, json, subprocess, sys, tempfile, time, hashlib
from pathlib import Path
exe = Path(sys.argv[1]).resolve(strict=True)
fixture = Path(__file__).resolve().parents[1] / 'docs/TASK_1_4A_DEMO'
marker = b'SVALINN-OFFLINE-DEMO-14A'
def run(*args, ok=True):
    p = subprocess.run([exe,'--store',store,*args], capture_output=True, text=True, encoding="utf-8", timeout=40)
    print('CLI', *args, 'exit', p.returncode, p.stdout.strip(), p.stderr.strip(),flush=True)
    assert (p.returncode == 0) == ok
    return [json.loads(x) for x in p.stdout.splitlines()]
def wait(file, predicate, child):
    end = time.monotonic()+12
    while time.monotonic()<end:
        if file.exists():
            for line in file.read_bytes().splitlines():
                try: row=json.loads(line)
                except ValueError: continue
                if predicate(row):return row
        if child.poll() is not None:break
        time.sleep(.01)
    raise AssertionError(f'missing event: {file.read_text() if file.exists() else "no log"}')
with tempfile.TemporaryDirectory(prefix='svalinn-check-', dir=None if os.name=='nt' else '/tmp') as tmp:
    base=Path(tmp).resolve(); root=base/'watch';vault=base/'vault';store=base/'store'
    root.mkdir();vault.mkdir()
    run('update','--feed',fixture/'feed','--public-key',fixture/'fixture.pub')
    (base/'Cargo.lock').write_text('[[package]]\nname="demo-widget"\nversion="1.9.0"\n')
    a=run('scan-vuln',base);assert a[1]['assessment']['findings']
    p=root/'sample.txt';p.write_bytes(marker);assert len(run('scan-file',p)[0]['alerts'])==2;p.unlink()
    times=[]
    for mode in ('audit','isolate'):
        log=base/(mode+'.jsonl'); args=[exe,'--store',store,'--jsonl',log,'watch',root,'--seconds','5']
        if mode=='isolate':args+=['--quarantine',vault]
        with subprocess.Popen(args,stdout=subprocess.DEVNULL) as child:
            try:
                wait(log,lambda r:r['event']=='ready',child)
                clean=root/(mode+'-clean');clean.write_text('ordinary text')
                assert wait(log,lambda r:r['event']=='scan' and r['path'].endswith(clean.name),child)['alerts']==[]
                for i in range(3):
                    p=root/f'{mode}-{i}.txt'; start=time.monotonic_ns();p.write_bytes(marker)
                    scan=wait(log,lambda r:r['event']=='scan' and r['path'].endswith(p.name),child)
                    times.append(time.monotonic_ns()-start);assert len(scan['alerts'])==2
                    if mode=='audit':assert p.read_bytes()==marker
                    else:
                        row=wait(log,lambda r:r['event']=='proposal_pending' and r['path'].endswith(p.name),child)
                        assert p.read_bytes()==marker and not (vault/row['id']).exists()
                        assert row['id'] in [x['proposal_id'] for x in run('proposals')[0]['items']]
                        assert run('approve',row['id'])[0]['code']=='PROPOSAL_APPROVED'
                        assert not p.exists(); item=row['id']
                assert child.wait(timeout=12)==0
            finally:
                if child.poll() is None:child.kill()
        rows=[json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
        print(mode,'events',len(rows),'stop',rows[-1])
        assert rows[-1]['event']=='stopped' and rows[-1]['drops_or_rescans']==0 and clean.exists()
    p.write_bytes(b'new occupant');run('restore',root,'--vault',vault,item,ok=False);assert p.read_bytes()==b'new occupant';p.unlink()
    run('restore',root,'--vault',vault,item);assert p.read_bytes()==marker
    run('watch',root,'--quarantine',root,'--seconds','1',ok=False)
    print("write-to-observed-alert ms", [round(t/1_000_000, 3) for t in times],
          "restored SHA256", hashlib.sha256(p.read_bytes()).hexdigest(), flush=True)
    if len(times) != 6 or max(times) > 1_000_000_000:
        raise RuntimeError("M1 controlled write-to-observed-alert gate: expected all 6 samples <= 1 second")
    print("PASS: all six controlled writes met the 1-second goal; this is not a general latency guarantee")
