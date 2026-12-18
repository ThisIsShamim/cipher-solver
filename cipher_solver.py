#!/usr/bin/env python3
"""
cipher_solver.py - an all-in-one classical cipher cracker for CTFs.

Handles: Caesar/ROT (all shifts), Atbash, Vigenere (auto key-length),
monoalphabetic substitution (hill-climbing), ROT47, and base64/hex/binary
decoding. Scores candidates with English quadgram statistics and, in 'auto'
mode, tries everything and ranks the most English-looking results.

Usage:
    python3 cipher_solver.py auto          < cipher.txt
    python3 cipher_solver.py caesar        < cipher.txt
    python3 cipher_solver.py vigenere      < cipher.txt
    python3 cipher_solver.py substitution  < cipher.txt   # needs lots of text
    python3 cipher_solver.py atbash        < cipher.txt
    python3 cipher_solver.py encoding      < cipher.txt
    (or pass a filename instead of stdin:  python3 cipher_solver.py auto file.txt)

No internet, no external libraries needed.
"""
import sys, math, random, base64, binascii, re
from collections import Counter
random.seed(1)

# ---- embedded English quadgram counts (top ~320) ----
QG={
"TION":21091061,"THER":16526653,"NTHE":16301258,"THAT":12879911,"OFTH":11969815,"WITH":10887814,"THES":10136939,"INGT":9727057,"OTHE":9378489,"FTHE":9339746,"INTH":8882000,"DTHE":8613373,"THEC":8264764,"TTHE":8185790,"SAND":8130562,"ATIO":8119142,"STHE":7834321,"HERE":7565489,"ETHE":7204778,"THEM":7137804,"THIS":7024487,"FROM":6991536,"MENT":6819272,"ANDT":6488233,"TING":6027138,"THEP":5736778,"RTHE":5736493,"THIN":5555061,"EDTO":5518573,"ONTH":5386254,"IONS":5270078,"HAVE":5194878,"NDTH":5182424,"THEI":5137872,"THEF":4797684,"THEY":4724448,"THEN":4722757,"OVER":4616560,"THET":4601233,"WHIC":4594560,"INGA":4584918,"ERTH":4579742,"EDTH":4568045,"EAND":4325707,"TOBE":4299188,"THEB":4267336,"NGTH":4162753,"HECO":4093014,"THEA":4037300,"TOTH":3911094,"WERE":3841397,"NAND":3836995,"WILL":3777182,"HEIR":3744451,"ENTI":3685917,"ATHE":3578499,"OULD":3545483,"THEL":3532348,"ORTH":3527649,"THEW":3525947,"ONOF":3502895,"INTE":3501262,"EVER":3497988,"IGHT":3484797,"COMP":3472184,"ATTH":3465933,"ONAL":3398327,"DING":3292159,"ANDI":3283896,"ANCE":3276422,"IONA":3238994,"GTHE":3206535,"FORT":3183884,"INTO":3170065,"THEE":3137906,"RING":3085444,"HESE":3077453,"ALLY":3058124,"EDBY":3009389,"THEO":3007963,"NDER":2990098,"THEG":2978967,"ANDS":2964994,"ERES":2935281,"MTHE":2915146,"EFOR":2911043,"INGS":2907686,"EDIN":2898263,"ANDA":2846852,"OUGH":2836766,"COMM":2806307,"ESTH":2798402,"YEAR":2760359,"FORE":2749177,"REST":2694746,"SAID":2672546,"NDIN":2667283,"RETH":2617593,"NTER":2617394,"ENTS":2616976,"OMTH":2602648,"ECON":2602363,"NING":2595587,"THOU":2594157,"TAND":2556578,"SION":2544046,"TIME":2541680,"OUND":2540743,"FORM":2531586,"SWIT":2514312,"LAND":2500203,"REAL":2492055,"KING":2486033,"PORT":2481535,"YTHE":2479794,"HTHE":2474333,"ECTI":2457584,"ATED":2450352,"THED":2432283,"ERAN":2423603,"HING":2415926,"TTER":2401422,"MAND":2349494,"NGTO":2346029,"SOME":2318831,"ALSO":2272179,"HEPR":2264113,"TTHA":2241899,"CTIO":2238788,"THRE":2236144,"MORE":2226699,"EWAS":2221574,"TFOR":2199828,"TORE":2194072,"STAT":2193875,"ALLT":2192982,"EPRO":2185669,"SIDE":2178067,"PART":2177409,"THAN":2172227,"OURS":2168887,"STHA":2147392,"EOFT":2146633,"SARE":2136673,"RAND":2121925,"BEFO":2114482,"CENT":2100779,"PLAY":2076384,"ENCE":2070719,"HICH":2066009,"SING":2058168,"CONT":2051639,"EVEN":2044936,"BUTT":2038854,"AFTE":2010597,"HEMO":2004426,"SENT":2004357,"FTER":2003476,"WHEN":1998236,"MBER":1995047,"ESTO":1978644,"INGI":1961244,"ICAL":1957590,"ERTO":1953115,"ORET":1951737,"TIVE":1949528,"PRES":1942885,"TINT":1938945,"INGO":1932406,"ABOU":1931491,"IONO":1920745,"STAN":1918197,"HEWA":1911604,"ASTH":1910727,"SFOR":1907495,"IRST":1904773,"ECOM":1898652,"BOUT":1883527,"ESTA":1871911,"DENT":1867605,"WORK":1861950,"HATT":1855838,"ABLE":1853875,"OUNT":1851478,"REAT":1842708,"THAS":1839880,"INST":1834447,"HEST":1826166,"DAND":1823795,"ETHA":1820247,"TERS":1819470,"FIRS":1819270,"WOUL":1816261,"BEEN":1805388,"THTH":1803360,"ITHT":1802652,"HESA":1789360,"SINT":1784676,"ESAN":1784502,"OFTI":1782294,"TURE":1774845,"VERS":1761482,"ORTE":1759282,"VERY":1752004,"TWAS":1737095,"ARET":1729466,"YAND":1728503,"STER":1721754,"COUN":1720141,"THEH":1713125,"HERT":1708964,"LING":1706713,"SOFT":1704206,"ENTA":1699782,"STOR":1697886,"CONS":1692766,"HISP":1686714,"TATE":1684321,"ITIO":1682234,"ITHA":1678384,"PROD":1678377,"ENTH":1674269,"EARS":1674228,"TEDT":1672432,"ATES":1671091,"ORME":1670067,"HEFI":1669464,"TSOF":1665923,"ERAL":1663096,"ATER":1658140,"ERIN":1647306,"NATI":1646197,"LIKE":1645573,"RATI":1639591,"EINT":1637991,"NGIN":1629144,"UTTH":1626574,"THOS":1617512,"ANDW":1617469,"ROMT":1612822,"ESTI":1602216,"UGHT":1598911,"ERED":1592912,"ANDC":1591317,"ANDH":1584076,"OFCO":1582496,"ALME":1558230,"ASON":1557925,"TSTO":1555979,"ANOT":1547969,"EMEN":1547678,"CALL":1542368,"ORIN":1541317,"ERSA":1540494,"WHAT":1537708,"DINT":1534038,"NTIN":1533224,"WASA":1521114,"LATE":1517775,"EREA":1502648,"ALLE":1498817,"DFOR":1498486,"CIAL":1496185,"TOFT":1493341,"UNDE":1492863,"ERSI":1490158,"ANDE":1489807,"ENTO":1480948,"OFYO":1478201,"ILLI":1474587,"ERAT":1472424,"CONC":1470581,"ERSO":1462656,"NFOR":1460850,"RENT":1450481,"ESIN":1448933,"SERV":1448589,"RATE":1446541,"STRA":1442405,"BECA":1441510,"CHAN":1439212,"MOST":1438813,"ANDO":1434745,"ANGE":1433384,"JUST":1428351,"ITIS":1428100,"GAME":1413581,"EARE":1406547,"ICAN":1405493,"BACK":1405245,"RECO":1403742,"THAR":1393609,"HEMA":1391989,"VING":1386608,"IDEN":1383820,"IVER":1382092,"VENT":1378744,"RESS":1376015,"AREA":1371458,"OINT":1369665,"DTHA":1365459,"STAR":1363805,"TIOF":1358999,"HAND":1354970,"EACH":1350272,"ENTE":1343108,"RIES":1335429,"OPLE":1323708,"EROF":1318205,"COME":1317743,"ANDP":1315447,"AINS":1313653,"EDAN":1309134,"INES":1308946,"ISTH":1306902,"EDON":1306416,"THEU":1306228,"FORA":1303370,"ONLY":1303135,"GAIN":1297562,
}

ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
ENG_ORDER = 'ETAOINSHRDLCUMWFGYPBVKJXQZ'
ENG_FREQ = {  # % frequency, for chi-squared
 'E':12.70,'T':9.06,'A':8.17,'O':7.51,'I':6.97,'N':6.75,'S':6.33,'H':6.09,
 'R':5.99,'D':4.25,'L':4.03,'C':2.78,'U':2.76,'M':2.41,'W':2.36,'F':2.23,
 'G':2.02,'Y':1.97,'P':1.93,'B':1.29,'V':0.98,'K':0.77,'J':0.15,'X':0.15,
 'Q':0.10,'Z':0.07}

_T = sum(QG.values())
_L = {q: math.log10(c/_T) for q, c in QG.items()}
_F = math.log10(0.01/_T)

def letters(s):           # keep A-Z only, uppercase
    return ''.join(c for c in s.upper() if c.isalpha())

def qscore(text):         # English-likeness (higher = better)
    t = letters(text)
    if len(t) < 4: return -1e9
    return sum(_L.get(t[i:i+4], _F) for i in range(len(t)-3)) / (len(t)-3)

# ---------- Caesar / ROT ----------
def caesar_shift(text, n):
    out=[]
    for c in text:
        if c.isupper(): out.append(chr((ord(c)-65+n)%26+65))
        elif c.islower(): out.append(chr((ord(c)-97+n)%26+97))
        else: out.append(c)
    return ''.join(out)

def solve_caesar(text):
    ct=letters(text)
    def chi(n):
        N=max(len(ct),1); cnt=Counter(ct); s=0.0
        for ch in ALPHA:
            obs=cnt.get(chr((ord(ch)-65+n)%26+65),0)
            exp=ENG_FREQ[ch]/100*N
            s+=(obs-exp)**2/exp
        return s
    K=min(range(26), key=chi)              # K = shift that was added
    dshift=(26-K)%26                       # decryption shift
    return [(f"Caesar/ROT (decrypt shift {dshift})", caesar_shift(text,dshift))]

# ---------- Atbash ----------
def atbash(text):
    out=[]
    for c in text:
        if c.isupper(): out.append(chr(90-(ord(c)-65)))
        elif c.islower(): out.append(chr(122-(ord(c)-97)))
        else: out.append(c)
    return ''.join(out)

def solve_atbash(text):
    return [("Atbash", atbash(text))]

# ---------- ROT47 ----------
def rot47(text):
    out=[]
    for c in text:
        o=ord(c)
        if 33<=o<=126: out.append(chr(33+((o-33+47)%94)))
        else: out.append(c)
    return ''.join(out)

def solve_rot47(text):
    return [("ROT47", rot47(text))]

# ---------- Vigenere ----------
def ic(seq):
    N=len(seq)
    if N<2: return 0
    cnt=Counter(seq)
    return sum(v*(v-1) for v in cnt.values())/(N*(N-1))

def best_key_lengths(ct, maxlen=20):
    scores=[]
    for L in range(1, maxlen+1):
        cols=[ct[i::L] for i in range(L)]
        avg=sum(ic(c) for c in cols)/L
        scores.append((L, avg))
    # English IC ~0.066; rank lengths whose avg IC is closest-above random
    scores.sort(key=lambda x:-x[1])
    return [L for L,_ in scores[:4]]

def best_caesar_for_column(col):
    best_n, best_chi = 0, 1e18
    N=len(col); cnt=Counter(col)
    for n in range(26):
        chi=0.0
        for i,ch in enumerate(ALPHA):
            observed=cnt.get(chr((ord(ch)-65+n)%26+65),0)
            expected=ENG_FREQ[ch]/100*N
            if expected>0: chi+=(observed-expected)**2/expected
        if chi<best_chi: best_chi, best_n = chi, n
    return best_n

def solve_vigenere(text):
    ct=letters(text)
    results=[]
    for L in best_key_lengths(ct):
        shifts=[best_caesar_for_column(ct[i::L]) for i in range(L)]
        key=''.join(chr(s%26+65) for s in shifts)   # key letters
        pt=''.join(caesar_shift(ct[i], (26-shifts[i%L])%26) for i in range(len(ct)))
        results.append((f"Vigenere key='{key}' (len {L})", pt))
    results.sort(key=lambda r:-qscore(r[1]))
    return results[:2]

# ---------- Monoalphabetic substitution (hill-climbing) ----------
def solve_substitution(text, restarts=80):
    ct=letters(text)
    if len(ct)<80: return [("Substitution (too little text)", ct)]
    def sc(t): return sum(_L.get(t[i:i+4], _F) for i in range(len(t)-3))
    def dec(t,k): return ''.join(k.get(c,c) for c in t)
    freq=[c for c,_ in Counter(ct).most_common()]
    for ch in ALPHA:
        if ch not in freq: freq.append(ch)
    best_key,best=None,-1e18
    for r in range(restarts):
        if r==0: key={freq[i]:ENG_ORDER[i] for i in range(26)}
        else:
            v=list(ENG_ORDER); random.shuffle(v); key={freq[i]:v[i] for i in range(26)}
        cur=sc(dec(ct,key)); imp=True
        while imp:
            imp=False; ks=list(key.keys())
            for a in range(26):
                for b in range(a+1,26):
                    ca,cb=ks[a],ks[b]; key[ca],key[cb]=key[cb],key[ca]
                    ns=sc(dec(ct,key))
                    if ns>cur+1e-9: cur,imp=ns,True
                    else: key[ca],key[cb]=key[cb],key[ca]
        if cur>best: best,best_key=cur,dict(key)
    keystr=''.join(best_key[c] for c in ALPHA)
    return [(f"Substitution key(A-Z->): {keystr}", dec(ct,best_key))]

# ---------- Encodings ----------
def solve_encoding(text):
    out=[]; s=text.strip()
    # base64
    try:
        if re.fullmatch(r'[A-Za-z0-9+/=\s]+', s) and len(s.replace('\n','').strip())%4==0:
            d=base64.b64decode(s).decode('utf-8','ignore')
            if d.isprintable(): out.append(("base64 decode", d))
    except Exception: pass
    # hex
    try:
        h=re.sub(r'\s','',s)
        if re.fullmatch(r'[0-9a-fA-F]+', h) and len(h)%2==0:
            out.append(("hex decode", bytes.fromhex(h).decode('utf-8','ignore')))
    except Exception: pass
    # binary
    try:
        b=re.sub(r'\s','',s)
        if re.fullmatch(r'[01]+', b) and len(b)%8==0:
            out.append(("binary decode", ''.join(chr(int(b[i:i+8],2)) for i in range(0,len(b),8))))
    except Exception: pass
    return out

# ---------- AUTO ----------
def solve_auto(text):
    cands=[]
    cands+=solve_encoding(text)
    cands+=solve_caesar(text)
    cands+=solve_atbash(text)
    cands+=solve_rot47(text)
    cands+=solve_vigenere(text)
    if len(letters(text))>=120:
        cands+=solve_substitution(text)
    ranked=sorted(cands, key=lambda c:-qscore(c[1]))
    return ranked

def main():
    args=[a for a in sys.argv[1:]]
    mode='auto'; fname=None
    for a in args:
        if a in ('auto','caesar','atbash','vigenere','substitution','rot47','encoding'): mode=a
        else: fname=a
    raw=open(fname).read() if fname else sys.stdin.read()
    fn={'auto':solve_auto,'caesar':solve_caesar,'atbash':solve_atbash,
        'vigenere':solve_vigenere,'substitution':solve_substitution,
        'rot47':solve_rot47,'encoding':solve_encoding}[mode]
    res=fn(raw)
    if not res:
        print("No candidate found."); return
    if mode=='auto':
        print("=== Top candidates (most English-looking first) ===\n")
        for i,(label,pt) in enumerate(res[:4],1):
            print(f"[{i}] {label}   (score {qscore(pt):.2f})")
            print("    " + pt[:300] + ("..." if len(pt)>300 else ""))
            print()
    else:
        for label,pt in res:
            print(f"# {label}\n{pt}\n")

if __name__=="__main__":
    main()