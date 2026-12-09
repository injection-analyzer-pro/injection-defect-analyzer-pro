import streamlit as st
import json, os, io, tempfile, hashlib, datetime, urllib.request, urllib.parse, time
from fpdf import FPDF
from PIL import Image
from google import genai
from google.genai import types
from defect_database import DEFECTS
from diagnostic_engine import build_guidance

st.set_page_config(page_title='Injection Defect Analyzer Pro', layout='wide')
st.markdown('<style>#MainMenu,footer,.stDeployButton,[data-testid="stToolbar"]{display:none!important;} .block-container{padding-top:1.5rem;}</style>', unsafe_allow_html=True)

T = {
 'IT': {'sub':'Piattaforma Diagnostica per lo Stampaggio ad Iniezione','ph':'Parametri di Processo','f':['Componente / codice','Materiale / grado','Macchina / tonnellaggio','Temperatura fuso (C)','Temperatura stampo (C)','Velocita / profilo iniezione','Pressione mantenimento'],'lic_hdr':'Licenza & Piano Attivo','free_msg':'Prova Gratuita: 1 analisi disponibile previa verifica email','pro_msg':'Licenza PRO Attiva (Scadenza: ','lic_mail':'Email o Azienda intestataria','lic_in':'Codice Licenza','lic_btn':'Attiva Licenza','lic_err':'Codice non valido, intestatario errato o scaduto.','buy_msg':'Prova gratuita completata. Sblocca analisi illimitate e report PDF ufficiali:','buy_btn':'Richiedi Licenza PRO (da 29 EUR/mese)','up':'Carica foto componente (obbligatorio)','cam':'Oppure scatta foto diretta','up_sp':'Scheda Parametri Pressa (opzionale: PDF, Excel, CSV, foto)','um':'Report Moldflow (opzionale: PDF, PPTX, foto)','nt':'Note tecniche operatore','rb':'Avvia Analisi Diagnostica','wp':'Carica o scatta prima una foto del componente.','es':'Motore diagnostico non configurato.','sp':'Analisi morfologica e incrocio parametri in corso...','tab1':'1. Diagnosi','tab2':'2. Azioni Correttive','tab3':'3. Report PDF','dt':'Difetto Rilevato','cf':'Affidabilita','sp_lbl':'Verifica Scheda Parametri','mf':'Correlazione Moldflow','ch':'Cause Probabili','ah':'Interventi Consigliati a Bordo Pressa','dl':'Scarica Report PDF Ufficiale','fb_hdr':'Registra Esito Prova (Anonimo)','fb_stat':'Risultato intervento','fb_opts':['Difetto risolto con le azioni suggerite','Risolto con modifica diversa','Difetto diverso da quello rilevato'],'fb_txt':'Parametro modificato per risolvere (opzionale):','fb_btn':'Salva Esito','fb_ok':'Esito registrato nello storico tecnico.','pt':'INJECTION DEFECT ANALYZER PRO - REPORT DIAGNOSTICO','em_lbl':'Email aziendale per 1 Prova Gratuita','send_btn':'Invia Codice','otp_used':'Questa email ha gia utilizzato la prova gratuita.','otp_sent':'Codice inviato! Controlla la tua casella email (anche la cartella Spam).','otp_err':'Email non valida o errore di invio.','otp_lbl':'Codice a 6 cifre ricevuto via email','otp_req':'Inserisci la tua email, clicca Invia Codice e digita il codice ricevuto prima di avviare.','psp':'VERIFICA SCHEDA PARAMETRI:','pm':'CORRELAZIONE MOLDFLOW:','pc':'CAUSE PROBABILI:','pa':'AZIONI CORRETTIVE:'},
 'EN': {'sub':'Injection Molding Diagnostic Platform','ph':'Process Parameters','f':['Part name / code','Material / grade','Machine / tonnage','Melt temp (C)','Mold temp (C)','Injection speed','Packing pressure'],'lic_hdr':'License & Active Plan','free_msg':'Free Trial: 1 analysis available upon email verification','pro_msg':'PRO License Active (Expires: ','lic_mail':'Registered Email or Company','lic_in':'License Code','lic_btn':'Activate License','lic_err':'Invalid code, wrong holder or expired.','buy_msg':'Free trial completed. Unlock unlimited analyses and official PDF reports:','buy_btn':'Request PRO License (from 29 EUR/mo)','up':'Upload part photo (required)','cam':'Or take a live photo','up_sp':'Press Setup Sheet (optional: PDF, Excel, CSV, photo)','um':'Moldflow Report (optional: PDF, PPTX, photo)','nt':'Operator technical notes','rb':'Run Diagnostic Analysis','wp':'Please upload or take a part photo first.','es':'Diagnostic engine not configured.','sp':'Morphological analysis and process cross-check in progress...','tab1':'1. Diagnosis','tab2':'2. Corrective Actions','tab3':'3. PDF Report','dt':'Detected Defect','cf':'Reliability','sp_lbl':'Setup Sheet Audit','mf':'Moldflow Correlation','ch':'Probable Root Causes','ah':'Recommended Press-Side Actions','dl':'Download Official PDF Report','fb_hdr':'Log Trial Outcome (Anonymous)','fb_stat':'Intervention result','fb_opts':['Defect solved with suggested actions','Solved with different adjustment','Different defect than detected'],'fb_txt':'Parameter adjusted to solve (optional):','fb_btn':'Save Outcome','fb_ok':'Outcome recorded in technical history.','pt':'INJECTION DEFECT ANALYZER PRO - DIAGNOSTIC REPORT','em_lbl':'Business Email for 1 Free Trial','send_btn':'Send Code','otp_used':'This email has already used the free trial.','otp_sent':'Code sent! Check your inbox (and your Spam folder).','otp_err':'Invalid email or sending error.','otp_lbl':'6-digit verification code received via email','otp_req':'Enter your email, click Send Code, and enter the received code first.','psp':'SETUP SHEET AUDIT:','pm':'MOLDFLOW CORRELATION:','pc':'PROBABLE ROOT CAUSES:','pa':'CORRECTIVE ACTIONS:'}
}
MASTER_SECRET = os.environ.get('IDA_LICENSE_SECRET') or st.secrets.get('IDA_LICENSE_SECRET', 'IDA_MASTER_KEY_2026_9981')
PAY_URL = os.environ.get('IDA_PAYMENT_URL') or st.secrets.get('IDA_PAYMENT_URL', 'https://stripe.com')
WEBHOOK_URL = os.environ.get('IDA_FEEDBACK_WEBHOOK') or st.secrets.get('IDA_FEEDBACK_WEBHOOK', '')

def verify_license(holder, code):
    try:
        h = holder.strip().lower()
        parts = code.strip().upper().split('-')
        if len(parts) != 3 or parts[0] != 'IDA': return False, ''
        exp, sig = parts[1], parts[2]
        if exp < datetime.date.today().strftime('%Y%m%d'): return False, ''
        expected = hashlib.sha256(f'{h}|{exp}|{MASTER_SECRET}'.encode()).hexdigest()[:10].upper()
        if sig == expected: return True, f'{exp[6:]}/{exp[4:6]}/{exp[:4]}'
    except Exception: pass
    return False, ''

def optimize_img(raw_bytes):
    im = Image.open(io.BytesIO(raw_bytes)).convert('RGB')
    im.thumbnail((1600, 1600))
    buf = io.BytesIO()
    im.save(buf, format='JPEG', quality=82, optimize=True)
    return buf.getvalue(), 'image/jpeg'

def load_kb():
    if os.path.exists('knowledge_base.txt'): return open('knowledge_base.txt', encoding='utf-8', errors='replace').read()[:4000]
    return ''

def request_otp(em, lg):
    if not WEBHOOK_URL or '@' not in em: return ''
    try:
        u = f'{WEBHOOK_URL}?action=send_otp&lang={lg}&email={urllib.parse.quote(em.strip().lower())}'
        res = urllib.request.urlopen(u, timeout=15).read().decode().strip()
        return res.split(':')[1] if res.startswith('OTP:') else res
    except Exception: return ''

def send_feedback(payload):
    if not WEBHOOK_URL: return
    try:
        req = urllib.request.Request(WEBHOOK_URL, data=json.dumps(payload).encode('utf-8'), headers={'Content-Type': 'application/json'}, method='POST')
        urllib.request.urlopen(req, timeout=10)
    except Exception: pass

for k, v in [('is_pro',False),('exp_date',''),('free_used',False),('lang','IT'),('last_res',None),('sent_otp',''),('otp_em','')]:
    if k not in st.session_state: st.session_state[k] = v

c_hdr, c_lang = st.columns([4, 1])
with c_hdr:
    st.title('Injection Defect Analyzer Pro')
    st.caption(T[st.session_state.lang]['sub'])
with c_lang:
    st.session_state.lang = st.selectbox('Lingua / Language', ['IT', 'EN'], index=0 if st.session_state.lang=='IT' else 1)
L = T[st.session_state.lang]
KEYS = list(DEFECTS.keys())
def parse_doc(u, label):
    if not u: return '', None, None
    n, r = u.name.lower(), u.getvalue()
    if n.endswith('.pdf'):
        from pypdf import PdfReader
        return '\n'.join(p.extract_text() or '' for p in PdfReader(io.BytesIO(r)).pages[:8])[:6000], None, None
    if n.endswith('.pptx'):
        from pptx import Presentation
        return '\n'.join(s.text for sl in Presentation(io.BytesIO(r)).slides[:12] for s in sl.shapes if hasattr(s,'text'))[:6000], None, None
    if n.endswith('.xlsx'):
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(r), data_only=True)
        rows = [' | '.join(str(v) for v in row if v is not None) for sh in wb.worksheets[:4] for row in sh.iter_rows(values_only=True) if any(v is not None for v in row)]
        return '\n'.join(rows)[:6000], None, None
    if n.endswith('.csv'): return r.decode('utf-8', errors='replace')[:6000], None, None
    opt, m = optimize_img(r)
    return f'{label} image attached.', opt, m

def run_diag(ib, mt, ak, d, inf, spt, spi, spm, mft, mfi, mfm, lg):
    ln = 'ITALIANO' if lg=='IT' else 'ENGLISH'
    kb = load_kb()
    pr = f'Senior injection molding process engineer. Write clear, natural, non-repetitive technical {ln}. Analyze molded part photo, press setup sheet (ONLY if provided), Moldflow report (ONLY if provided), and historical solved cases. Reply ONLY valid JSON with exact keys: label (one of {KEYS}), defect_display (name in {ln}), confidence (0-1), visual_evidence (3 concise technical bullets in {ln}), setup_audit (concise evaluation in {ln} ONLY if setup sheet is provided, otherwise empty string ""), moldflow_correlation (concise correlation in {ln} ONLY if Moldflow is provided, otherwise empty string ""), causes_loc (5 items in {ln}), actions_loc (5 concrete parameter adjustments in {ln}), warning_loc (concise caution note in {ln}).'
    cl = genai.Client(api_key=ak.strip())
    cts = [f'{pr}\nSolvedCases:{kb}\nNotes:{d}\nQuickParams:{inf}\nSetupSheet:{spt}\nMoldflow:{mft}', types.Part.from_bytes(data=ib, mime_type=mt)]
    if spi: cts.append(types.Part.from_bytes(data=spi, mime_type=spm))
    if mfi: cts.append(types.Part.from_bytes(data=mfi, mime_type=mfm))
    models = ['gemini-3.8-flash', 'gemini-3.7-flash', 'gemini-3.5-flash', 'gemini-3.5-flash-lite', 'gemini-flash-latest', 'gemini-flash-lite-latest']
    for idx, m in enumerate(models):
        try:
            res = cl.models.generate_content(model=m, contents=cts, config=types.GenerateContentConfig(response_mime_type='application/json'))
            break
        except Exception:
            if idx == len(models)-1: raise RuntimeError('Server occupati, riprova tra 5 secondi / Servers busy, retry in 5s.')
            time.sleep(1)
    return json.loads(res.text)

def ct(t): return str(t).encode('latin-1','replace').decode('latin-1')
def mk_pdf(df, cf, spc, mc, cs, ac, ib, L):
    p = FPDF(); p.add_page(); p.set_font('Helvetica','B',14); p.set_x(10); p.cell(190,10,ct(L['pt']),ln=True)
    p.set_font('Helvetica','B',12); p.set_x(10); p.cell(190,10,ct(f"{L['dt']}: {df} ({cf}%)"),ln=True)
    try:
        with tempfile.NamedTemporaryFile(delete=False,suffix='.jpg') as tmp:
            Image.open(io.BytesIO(ib)).convert('RGB').save(tmp.name,format='JPEG',quality=85); p.image(tmp.name,x=10,w=80); os.unlink(tmp.name)
        p.ln(4)
    except Exception: pass
    if spc: p.set_font('Helvetica','B',11); p.set_x(10); p.cell(190,7,ct(L['psp']),ln=True); p.set_font('Helvetica','',10); p.set_x(10); p.multi_cell(190,5,ct(spc)); p.ln(3)
    if mc: p.set_font('Helvetica','B',11); p.set_x(10); p.cell(190,7,ct(L['pm']),ln=True); p.set_font('Helvetica','',10); p.set_x(10); p.multi_cell(190,5,ct(mc)); p.ln(3)
    p.set_font('Helvetica','B',11); p.set_x(10); p.cell(190,7,ct(L['pc']),ln=True); p.set_font('Helvetica','',10)
    for c in cs: p.set_x(10); p.multi_cell(190,5,ct(f'- {c}'))
    p.ln(3); p.set_font('Helvetica','B',11); p.set_x(10); p.cell(190,7,ct(L['pa']),ln=True); p.set_font('Helvetica','',10)
    for i,a in enumerate(ac,1): p.set_x(10); p.multi_cell(190,5,ct(f'{i}. {a}'))
    return bytes(p.output())
with st.sidebar:
    st.header(L['lic_hdr'])
    if st.session_state.is_pro: st.success(f"{L['pro_msg']}{st.session_state.exp_date})")
    else:
        if not st.session_state.free_used: st.info(L['free_msg'])
        else: st.warning(L['buy_msg']); st.link_button(L['buy_btn'], PAY_URL, type='primary', use_container_width=True)
        hm = st.text_input(L['lic_mail']); ci = st.text_input(L['lic_in'], type='password')
        if st.button(L['lic_btn']):
            ok, exp = verify_license(hm, ci)
            if ok: st.session_state.is_pro = True; st.session_state.exp_date = exp; st.rerun()
            else: st.error(L['lic_err'])
    st.divider(); st.header(L['ph']); flds = {k: st.text_input(k) for k in L['f']}

c1, c2 = st.columns([1, 1.3], gap='large')
with c1:
    up_gal = st.file_uploader(L['up'], type=['jpg','jpeg','png','webp','heic'])
    with st.expander(L['cam']): up_cam = st.camera_input(L['cam'], label_visibility='collapsed')
    up = up_cam or up_gal
    if up: st.image(up, use_container_width=True)
    with st.expander('Dati Aggiuntivi / Additional Files (Setup Sheet, Moldflow, Notes)'):
        up_sp = st.file_uploader(L['up_sp'], type=['pdf','xlsx','csv','jpg','jpeg','png'])
        um = st.file_uploader(L['um'], type=['pdf','pptx','jpg','jpeg','png'])
        ds = st.text_area(L['nt'])

with c2:
    if not st.session_state.is_pro and st.session_state.free_used and not st.session_state.last_res:
        st.error(L['buy_msg']); st.link_button(L['buy_btn'], PAY_URL, type='primary', use_container_width=True)
    else:
        trial_em, otp_in = '', ''
        if not st.session_state.is_pro:
            c_e1, c_e2 = st.columns([2, 1])
            with c_e1: trial_em = st.text_input(L['em_lbl'])
            with c_e2:
                st.write('')
                if st.button(L['send_btn']):
                    r_otp = request_otp(trial_em, st.session_state.lang)
                    if r_otp == 'USED': st.error(L['otp_used'])
                    elif len(r_otp) == 6: st.session_state.sent_otp = r_otp; st.session_state.otp_em = trial_em.strip().lower(); st.success(L['otp_sent'])
                    else: st.error(L['otp_err'])
            otp_in = st.text_input(L['otp_lbl'])
        if st.button(L['rb'], type='primary', use_container_width=True):
            if not st.session_state.is_pro:
                if not st.session_state.sent_otp or otp_in.strip() != st.session_state.sent_otp or trial_em.strip().lower() != st.session_state.otp_em:
                    st.error(L['otp_req'])
                    st.stop()
            ak = os.environ.get('IDA_GEMINI_API_KEY') or st.secrets.get('IDA_GEMINI_API_KEY', '')
            if not up: st.warning(L['wp'])
            elif not ak: st.error(L['es'])
            else:
                with st.spinner(L['sp']):
                    try:
                        rw, _ = optimize_img(up.getvalue()); spt, spi, spm = parse_doc(up_sp, 'Setup'); mft, mfi, mfm = parse_doc(um, 'Moldflow')
                        rs = run_diag(rw, 'image/jpeg', ak, ds, json.dumps(flds), spt, spi, spm, mft, mfi, mfm, st.session_state.lang)
                        if not st.session_state.is_pro:
                            st.session_state.free_used = True
                            send_feedback({'type':'trial','email':trial_em.strip().lower(),'date':str(datetime.datetime.now()),'ip':'verified_otp'})
                        st.session_state.last_res = {'rs': rs, 'rw': rw, 'flds': flds, 'ds': ds, 'has_sp': bool(up_sp), 'has_mf': bool(um)}
                    except Exception as e: st.error(f'Error: {e}')
    if st.session_state.last_res:
        lr = st.session_state.last_res; rs, rw = lr['rs'], lr['rw']
        kl = rs.get('label', 'Altro / non identificato'); dsh = rs.get('defect_display', kl)
        cf = int(float(rs.get('confidence', 0.8))*100); g = build_guidance(kl, lr['flds'], lr['ds'])
        cs = g['causes_to_check'] if st.session_state.lang=='IT' else rs.get('causes_loc', g['causes_to_check'])
        ac = g['recommended_tests'] if st.session_state.lang=='IT' else rs.get('actions_loc', g['recommended_tests'])
        wn = g['warning'] if st.session_state.lang=='IT' else rs.get('warning_loc', g['warning'])
        sp_txt = rs.get('setup_audit','') if lr.get('has_sp') else ''
        mf_txt = rs.get('moldflow_correlation','') if lr.get('has_mf') else ''
        t1, t2, t3 = st.tabs([L['tab1'], L['tab2'], L['tab3']])
        with t1:
            st.success(f"### {L['dt']}: {dsh} ({L['cf']}: {cf}%)")
            for ev in rs.get('visual_evidence', []): st.write(f'- {ev}')
            if sp_txt: st.warning(f"**{L['sp_lbl']}:** {sp_txt}")
            if mf_txt: st.info(f"**{L['mf']}:** {mf_txt}")
        with t2:
            st.markdown(f"#### {L['ch']}")
            for c in cs: st.write(f'- {c}')
            st.divider()
            st.markdown(f"#### {L['ah']}")
            for i,a in enumerate(ac,1): st.write(f'**{i}.** {a}')
            st.warning(wn)
        with t3:
            st.download_button(L['dl'], data=mk_pdf(dsh, cf, sp_txt, mf_txt, cs, ac, rw, L), file_name='report_diagnostico.pdf', mime='application/pdf', type='primary', use_container_width=True)
            st.divider()
            st.subheader(L['fb_hdr'])
            fst = st.selectbox(L['fb_stat'], L['fb_opts'])
            ftx = st.text_input(L['fb_txt'])
            if st.button(L['fb_btn']):
                send_feedback({'date': str(datetime.datetime.now()), 'defect': kl, 'material': lr['flds'].get(L['f'][1],''), 'outcome': fst, 'solution': ftx})
                st.success(L['fb_ok'])
