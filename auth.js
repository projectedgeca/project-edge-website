/* Project Edge — Supabase Authentication, Phase 1 + Phase 1.2 (registration & age eligibility)
   Email + password, invitations, password reset, logout, account page.
   Phase 1.2: optional self-registration, shown ONLY when config.js sets REGISTRATION_OPEN: true AND the
   server allows it (Supabase sign-ups enabled + pe_private.settings.registration_open). Age is checked in the
   browser from a date of birth that is never sent or stored; the server only receives the age group and
   independently enforces eligibility (Before User Created hook + database triggers, see /sql).
   Phase 1.2 r2: Cloudflare Turnstile (CAPTCHA) when config.js sets TURNSTILE_SITE_KEY. Tokens are verified
   SERVER-SIDE only: by Supabase Auth (log in, sign up, password reset, resend) and by the "registration-ticket"
   Edge Function (eligibility tickets). The Turnstile SECRET key never appears in browser code.
   Optional staging safety: ENV: 'staging' shows a banner; ALLOWED_HOSTS limits where this config works.
   Uses only the Project URL and the PUBLISHABLE key from config.js. No secrets. No mock logins:
   if configuration or the library is missing, the login page says so and the form is not shown. */
(function () {
  'use strict';
  var C = window.PE_CONFIG || {}, sb = null, session = null, ready = false, reason = '';
  var pending = null, flash = '', flashPage = '', mode = 'login', fails = [], lockUntil = 0;
  var TYPES = ['invite', 'recovery', 'email', 'signup', 'magiclink', 'email_change'];
  var MIN_PW = 12;
  var TS_KEY = (typeof C.TURNSTILE_SITE_KEY === 'string' && /^[0-9]x[A-Za-z0-9_-]{8,64}$/.test(C.TURNSTILE_SITE_KEY.trim())) ? C.TURNSTILE_SITE_KEY.trim() : '';
  /* Self-registration requires CAPTCHA: the eligibility-ticket Edge Function always verifies a Turnstile token. */
  var REG_OPEN = C.REGISTRATION_OPEN === true && !!TS_KEY;
  if (C.REGISTRATION_OPEN === true && !TS_KEY) console.warn('Project Edge: REGISTRATION_OPEN needs a valid TURNSTILE_SITE_KEY; registration stays closed.');
  var TICKET_URL = String(C.SUPABASE_URL || '').trim().replace(/\/+$/, '') + '/functions/v1/registration-ticket';
  /* Must match pe_private.legal_documents (current versions). The server rejects outdated versions. */
  var LEGAL = { terms: '2026-11-17-draft', privacy: '2026-11-17-draft', label: ['November 17, 2026 (draft)', '17 novembre 2026 (ébauche)'] };
  function newReg() { return { step: 1, band: '', blocked: false, d: '', m: '', y: '', email: '', p1: '', p2: '', terms: false, privacy: false, mkt: false, sentTo: '', resendAt: 0, focus: false }; }
  var reg = newReg(), stat = { uid: '', d: null, busy: false };
  /* r3: completion of PENDING accounts (invitations, accounts created before Phase 1.2). */
  function newCmp() { return { step: 1, band: '', d: '', m: '', y: '', terms: false, privacy: false, mkt: false, focus: false }; }
  var cmp = newCmp();

  function T(a) { return t(a); }
  function Q(s) { return document.querySelector(s); }
  function go(h) { if (location.hash !== h) { location.hash = h; } else { dispatchEvent(new HashChangeEvent('hashchange')); } }
  function cur() { return (location.hash || '#home').slice(1); }

  /* ---------- configuration checks ---------- */
  function check() {
    var u = String(C.SUPABASE_URL || '').trim().replace(/\/+$/, ''), k = String(C.SUPABASE_PUBLISHABLE_KEY || '').trim();
    if (!u || !k) return 'noconfig';
    if (!/^https:\/\/[a-z0-9-]{8,40}\.supabase\.co$/.test(u)) return 'badurl';
    if (/^sb_secret_/.test(k)) return 'secret';
    var p = k.split('.');
    if (p.length === 3) {
      try { var pl = JSON.parse(atob(p[1].replace(/-/g, '+').replace(/_/g, '/'))); if (pl.role && pl.role !== 'anon') return 'secret'; }
      catch (e) { return 'badkey'; }
    } else if (!/^sb_publishable_[A-Za-z0-9_-]+$/.test(k)) return 'badkey';
    if (C.ALLOWED_HOSTS !== undefined && (!Array.isArray(C.ALLOWED_HOSTS) || C.ALLOWED_HOSTS.indexOf(location.hostname) < 0)) return 'wronghost';
    if (!window.supabase || typeof window.supabase.createClient !== 'function') return 'nolib';
    return 'ok';
  }

  /* ---------- link data: captured and REMOVED from the address bar by the inline script in <head> ---------- */
  var link = window.__PE_LINK || null, linkTokens = null, linkCode = null, verifying = false;
  try { delete window.__PE_LINK; } catch (e) { window.__PE_LINK = undefined; }
  function okJwt(x) { return typeof x === 'string' && x.length < 4096 && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(x); }
  if (link) {
    var lt = link.type || '';
    if (link.error || link.error_code) { setFlash('linkerr', 'login'); }
    else if (link.token_hash && TYPES.indexOf(lt) >= 0) { pending = { th: link.token_hash, ty: lt }; }              /* custom email templates (later) */
    else if (okJwt(link.access_token) && typeof link.refresh_token === 'string' && link.refresh_token.length < 512 && (lt === 'invite' || lt === 'recovery')) { linkTokens = { at: link.access_token, rt: link.refresh_token, ty: lt }; verifying = true; } /* default Supabase emails (implicit) */
    else if (typeof link.code === 'string' && /^[A-Za-z0-9._~-]{8,512}$/.test(link.code)) { linkCode = link.code; verifying = true; }    /* PKCE */
    else { setFlash('linkerr', 'login'); }
    link = null;
  }
  function markSignup() { try { localStorage.setItem('pe_signup_req', String(Date.now())); } catch (e) { } }
  function takeSignup() { try { var v = +localStorage.getItem('pe_signup_req'); localStorage.removeItem('pe_signup_req'); return !!v && Date.now() - v < 86400000; } catch (e) { return false; } }
  function markRecovery() { try { localStorage.setItem('pe_recovery_req', String(Date.now())); } catch (e) { } }
  function takeRecovery() { try { var v = +localStorage.getItem('pe_recovery_req'); localStorage.removeItem('pe_recovery_req'); return !!v && Date.now() - v < 3600000; } catch (e) { return false; } }

  reason = check();
  if (reason === 'secret') { console.error('Project Edge: a secret key was found in config.js. Authentication is disabled. Remove it and rotate that key in Supabase.'); }

  /* ---------- messages (English / Canadian French) ---------- */
  var M = {
    cred: ['Incorrect email or password.', 'Courriel ou mot de passe incorrect.'],
    unconf: ['Your email is not confirmed yet. Use the link in your confirmation or invitation email.', 'Votre courriel n’est pas encore confirmé. Utilisez le lien de votre courriel de confirmation ou d’invitation.'],
    invonly: ['Accounts are by invitation only. Public registration is not available.', 'Les comptes sont offerts sur invitation seulement. L’inscription publique n’est pas offerte.'],
    rate: ['Too many attempts. Please wait a few minutes and try again.', 'Trop de tentatives. Veuillez patienter quelques minutes et réessayer.'],
    locked: ['Too many failed attempts. Please wait 30 seconds.', 'Trop de tentatives échouées. Veuillez patienter 30 secondes.'],
    network: ['Could not reach the sign-in service. Check your connection and try again.', 'Impossible de joindre le service de connexion. Vérifiez votre connexion et réessayez.'],
    expired: ['This link is invalid or has expired. Ask for a new invitation or request a new password reset.', 'Ce lien est invalide ou a expiré. Demandez une nouvelle invitation ou un nouveau lien de réinitialisation.'],
    weak: ['This password is too weak. Use at least ' + MIN_PW + ' characters.', 'Ce mot de passe est trop faible. Utilisez au moins ' + MIN_PW + ' caractères.'],
    same: ['Choose a password different from the previous one.', 'Choisissez un mot de passe différent du précédent.'],
    nosess: ['Your session has ended. Please log in again.', 'Votre session est terminée. Veuillez vous reconnecter.'],
    generic: ['Something went wrong. Please try again.', 'Un problème est survenu. Veuillez réessayer.'],
    missing: ['Please fill in all fields.', 'Veuillez remplir tous les champs.'],
    short: ['Use at least ' + MIN_PW + ' characters.', 'Utilisez au moins ' + MIN_PW + ' caractères.'],
    nomatch: ['The two passwords do not match.', 'Les deux mots de passe ne correspondent pas.'],
    sent: ['If an account exists for this email, a reset link has been sent. Check your inbox.', 'Si un compte existe pour ce courriel, un lien de réinitialisation a été envoyé. Vérifiez votre boîte de réception.'],
    loggedout: ['You have been logged out.', 'Vous avez été déconnecté.'],
    needlogin: ['Please log in to see your account.', 'Veuillez vous connecter pour voir votre compte.'],
    linkerr: ['This link is invalid or has expired. Ask for a new invitation, a new password reset link or a new confirmation email.', 'Ce lien est invalide ou a expiré. Demandez une nouvelle invitation, un nouveau lien de réinitialisation ou un nouveau courriel de confirmation.'],
    pkce: ['This link must be opened in the same browser where you asked for it. If you were confirming a new account, your email may already be confirmed: try logging in. Otherwise, request a new link from the log-in page.', 'Ce lien doit être ouvert dans le même navigateur que celui où vous l’avez demandé. Si vous confirmiez un nouveau compte, votre courriel est peut-être déjà confirmé : essayez de vous connecter. Sinon, demandez un nouveau lien depuis la page de connexion.'],
    verifying: ['Verifying your link…', 'Vérification de votre lien…'],
    pwset: ['Your password has been saved.', 'Votre mot de passe a été enregistré.'],
    confirmed: ['Your email is confirmed. Welcome to Project Edge!', 'Votre courriel est confirmé. Bienvenue chez Project Edge!'],
    dobmissing: ['Please enter your full date of birth (day, month and year).', 'Veuillez entrer votre date de naissance complète (jour, mois et année).'],
    dobinvalid: ['This date of birth is not valid. Please check it.', 'Cette date de naissance n’est pas valide. Veuillez la vérifier.'],
    bademail: ['Please enter a valid email address.', 'Veuillez entrer une adresse courriel valide.'],
    needconsent: ['To create an account, you must accept the Terms of Service and the Privacy Policy.', 'Pour créer un compte, vous devez accepter les Conditions d’utilisation et la Politique de confidentialité.'],
    termsold: ['Our Terms or Privacy Policy were just updated. Please reload the page and review them again.', 'Nos Conditions ou notre Politique de confidentialité viennent d’être mises à jour. Veuillez recharger la page et les relire.'],
    regclosed: ['Registration is not available right now. Accounts are currently by invitation only.', 'L’inscription n’est pas offerte pour le moment. Les comptes sont actuellement offerts sur invitation seulement.'],
    regfail: ['We could not create your account. Please try again later or contact projectedgeca@gmail.com.', 'Nous n’avons pas pu créer votre compte. Veuillez réessayer plus tard ou écrire à projectedgeca@gmail.com.'],
    resent: ['If an unconfirmed account exists for this email, a new confirmation link has been sent.', 'Si un compte non confirmé existe pour ce courriel, un nouveau lien de confirmation a été envoyé.'],
    srvdown: ['Registration is temporarily unavailable. Please try again later.', 'L’inscription est temporairement indisponible. Veuillez réessayer plus tard.'],
    cmpdone: ['Thank you. Your account is now complete.', 'Merci. Votre compte est maintenant complété.'],
    wait: ['Please wait a minute before requesting another email.', 'Veuillez patienter une minute avant de demander un autre courriel.'],
    captcha: ['The security check could not be completed. Please try again.', 'La vérification de sécurité n’a pas pu être effectuée. Veuillez réessayer.'],
    captchaexp: ['The security check expired. Please try again.', 'La vérification de sécurité a expiré. Veuillez réessayer.'],
    captchaload: ['The security check could not load. Check your connection, allow challenges.cloudflare.com in any content blocker, then reload the page.', 'La vérification de sécurité n’a pas pu se charger. Vérifiez votre connexion, autorisez challenges.cloudflare.com dans votre bloqueur de contenu, puis rechargez la page.'],
    captchasrv: ['The security check service is temporarily unavailable. Please try again in a few minutes.', 'Le service de vérification de sécurité est temporairement indisponible. Veuillez réessayer dans quelques minutes.'],
    captchawait: ['Please complete the security check below to continue.', 'Veuillez effectuer la vérification de sécurité ci-dessous pour continuer.'],
    captchabusy: ['Running a quick security check…', 'Vérification de sécurité en cours…']
  };
  var CFG = {
    noconfig: ['Sign-in is not configured on this site yet. Please check back soon.', 'La connexion n’est pas encore configurée sur ce site. Revenez bientôt.'],
    badurl: ['The sign-in configuration is invalid (Project URL). Sign-in is disabled.', 'La configuration de connexion est invalide (URL du projet). La connexion est désactivée.'],
    badkey: ['The sign-in configuration is invalid (key). Sign-in is disabled.', 'La configuration de connexion est invalide (clé). La connexion est désactivée.'],
    secret: ['A secret key was detected in the site configuration. Sign-in has been disabled for safety. The site owner must remove it and rotate the key.', 'Une clé secrète a été détectée dans la configuration du site. La connexion a été désactivée par sécurité. Le propriétaire du site doit la retirer et la renouveler.'],
    wronghost: ['This sign-in configuration is not allowed on this website address. Sign-in is disabled.', 'Cette configuration de connexion n’est pas autorisée à cette adresse Web. La connexion est désactivée.'],
    nolib: ['The authentication library is not installed on this site. Sign-in is disabled.', 'La bibliothèque d’authentification n’est pas installée sur ce site. La connexion est désactivée.']
  };

  function errKey(err) {
    var c = ((err && err.code) || '') + ' ' + ((err && err.message) || ''), s = err && err.status;
    if (s === 429 || /rate.?limit|too many|over_.*limit/i.test(c)) return 'rate';
    if (/captcha/i.test(c)) return 'captcha';
    if (/invalid_credentials|invalid login/i.test(c)) return 'cred';
    if (/email_not_confirmed|not confirmed/i.test(c)) return 'unconf';
    if (/signup.*(disabled|not allowed)|signups? not allowed/i.test(c)) return 'invonly';
    if (/weak_password|password.*(short|weak|least)/i.test(c)) return 'weak';
    if (/same_password|different from the old/i.test(c)) return 'same';
    if (/code verifier|verifier|pkce/i.test(c)) return 'pkce';
    if (/otp_expired|expired|invalid.*(token|otp)|token.*invalid/i.test(c)) return 'expired';
    if (/session|jwt|not authenticated|missing/i.test(c)) return 'nosess';
    if (/failed to fetch|network|load failed/i.test(c)) return 'network';
    if (/email_address_invalid|invalid.*email|email.*invalid|validation_failed/i.test(c)) return 'bademail';
    return 'generic';
  }
  /* Registration errors: the server's reasons are mapped to a few neutral messages (no account enumeration). */
  function regErr(err) {
    var c = ((err && err.code) || '') + ' ' + ((err && err.message) || '');
    if (/pe_rate_limited/.test(c)) return 'rate';
    if (/pe_terms_outdated/.test(c)) return 'termsold';
    if (/pe_consent_required/.test(c)) return 'needconsent';
    if (/pe_registration_closed|PGRST202|could not find the function/i.test(c)) return 'regclosed';
    var k = errKey(err);
    if (k === 'invonly') return 'regclosed';
    return (k === 'rate' || k === 'weak' || k === 'network' || k === 'bademail' || k === 'captcha') ? k : 'regfail';
  }

  /* ---------- small UI helpers (user data is only ever set with textContent) ---------- */
  function box(id) { return Q('#' + id + ' .wrap'); }
  function note(kind, key) { return '<p class="msg ' + kind + '" role="status">' + T(M[key]) + '</p>'; }
  function setFlash(k, page) { flash = k; flashPage = page; }
  /* r4: a page-level message ("flash") belongs to the screen it was raised for. It is marked .fl so it can be
     removed as soon as the visitor switches form (Log in / Forgot password / Resend) or submits a form. */
  function takeFlash() { return flash ? note((flash === 'loggedout' || flash === 'pwset' || flash === 'confirmed' || flash === 'cmpdone' ? 'good' : 'err') + ' fl', flash) : ''; }
  function clearFlash() { flash = ''; flashPage = ''; var x = document.querySelectorAll('.pg p.msg.fl'); for (var i = 0; i < x.length; i++) x[i].remove(); }
  function setMsg(form, kind, key) { var m = form.querySelector('.fm'); m.className = 'msg fm ' + kind; m.textContent = T(M[key]); m.hidden = false; }
  function busy(form, on) { var b = form.querySelector('button[type=submit]'); b.disabled = on; form.setAttribute('aria-busy', on ? 'true' : 'false'); }
  var EYE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M12 6.7V4.5M7.3 7.6 6.2 5.6M16.7 7.6l1.1-2" stroke-width="1.4" opacity=".75"/><path d="M2.5 13.2C4.8 9.6 8 7.8 12 7.8s7.2 1.8 9.5 5.4c-2.3 3.6-5.5 5.4-9.5 5.4s-7.2-1.8-9.5-5.4z"/><circle cx="12" cy="13.2" r="2.7"/></svg>', EYEOFF = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M12 6.7V4.5M7.3 7.6 6.2 5.6M16.7 7.6l1.1-2" stroke-width="1.4" opacity=".75"/><path d="M2.5 13.2C4.8 9.6 8 7.8 12 7.8s7.2 1.8 9.5 5.4c-2.3 3.6-5.5 5.4-9.5 5.4s-7.2-1.8-9.5-5.4z"/><circle cx="12" cy="13.2" r="2.7"/><path d="M4.5 4.5l15 15" stroke="var(--ib)" stroke-width="4.6"/><path d="M4.5 4.5l15 15"/></svg>';
  function eyeBtn(id) { return '<button type="button" class="eye" data-eye="' + id + '" aria-controls="' + id + '" aria-label="' + T(['Show password', 'Afficher le mot de passe']) + '">' + EYE + '</button>'; }
  /* r4: noEye = true for "Confirm password" fields (no show/hide button); primary password fields keep it. */
  function field(id, label, type, ac, noEye) {
    var inp = '<input id="' + id + '" name="' + id + '" type="' + type + '" autocomplete="' + ac + '" required' + (ac === 'new-password' ? ' minlength="' + MIN_PW + '"' : '') + ' maxlength="256">';
    return '<label for="' + id + '">' + label + '</label>' + (type === 'password' && !noEye ? '<div class="pw">' + inp + eyeBtn(id) + '</div>' : inp);
  }
  function hidePw(root) { var bs = root.querySelectorAll('button.eye'); for (var i = 0; i < bs.length; i++) { var inp = document.getElementById(bs[i].getAttribute('data-eye')); if (inp && inp.type !== 'password') { inp.type = 'password'; bs[i].innerHTML = EYE; bs[i].setAttribute('aria-label', T(['Show password', 'Afficher le mot de passe'])); } } }
  document.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('button.eye'); if (!b) return;
    var inp = document.getElementById(b.getAttribute('data-eye')); if (!inp) return;
    var show = inp.type === 'password'; inp.type = show ? 'text' : 'password';
    b.innerHTML = show ? EYEOFF : EYE; b.setAttribute('aria-label', show ? T(['Hide password', 'Masquer le mot de passe']) : T(['Show password', 'Afficher le mot de passe']));
  });
  function head(en, fr, sub) { return '<div class="eyebrow">' + T(['ACCOUNT', 'COMPTE']) + '</div><h1>' + T(en) + '</h1>' + (sub ? '<p class="sub">' + T(sub) + '</p>' : ''); }
  function envBar() {
    if (C.ENV !== 'staging') return;
    var b = document.getElementById('pe-env');
    if (!b) { b = document.createElement('div'); b.id = 'pe-env'; b.setAttribute('role', 'note'); document.body.insertBefore(b, document.body.firstChild); }
    b.textContent = T(['STAGING · Test environment · Fictional data and authorized test emails only', 'PRÉPRODUCTION · Environnement de test · Données fictives et courriels de test autorisés seulement']);
  }
  function setNav() {
    envBar();
    var a = document.getElementById('authlink'); if (!a) return;
    a.textContent = session ? T(['Account', 'Mon compte']) : T(['Log in', 'Connexion']);
    a.setAttribute('href', session ? '#account' : '#login');
  }
  function disabledView(id) {
    box(id).innerHTML = '<div class="auth">' + head(['Log in', 'Connexion']) + '<div class="card"><p>' + T(CFG[reason] || CFG.noconfig) + '</p><p class="note">' + T(['Questions? Email projectedgeca@gmail.com.', 'Des questions? Écrivez à projectedgeca@gmail.com.']) + '</p></div></div>';
  }
  function loading(id, key) { box(id).innerHTML = '<div class="auth">' + head(['Account', 'Mon compte']) + '<p class="msg" role="status">' + (key ? T(M[key]) : T(['Checking your session…', 'Vérification de votre session…'])) + '</p></div>'; }

  /* ---------- Cloudflare Turnstile (CAPTCHA) ----------
     Loaded only when TURNSTILE_SITE_KEY is set. r4 performance changes (server-side validation unchanged):
     * No Cloudflare contact on a mere page view. The script loads and the challenge starts in the background
       as soon as the visitor starts using a protected form (focus or tap), or when registration step 4 opens,
       so the single-use token is usually ready by the time the button is pressed.
     * A ready token is used at most once and only while younger than 270 s (Cloudflare's limit is 300 s);
       otherwise a fresh challenge runs at submit, exactly as before.
     * Registration needs two tokens (Edge Function + Supabase sign-up): two widgets solve them in parallel
       instead of one after the other.
     * "Complete the security check below" is shown only when Cloudflare really asks for an interaction.
     Execution mode "execute"; invisible unless Cloudflare needs the visitor to interact. */
  var tsLoad = null, tsW = [], TS_FRESH = 270000;
  function tsBox(id) { return TS_KEY ? '<div class="ts" id="' + id + '" aria-live="polite"></div>' : ''; }
  function tsReady() {
    if (window.turnstile && typeof window.turnstile.render === 'function') return Promise.resolve(window.turnstile);
    if (tsLoad) return tsLoad;
    tsLoad = new Promise(function (res, rej) {
      var sc = document.createElement('script'), done = false;
      var t = setTimeout(function () { if (!done) { done = true; tsLoad = null; rej('load'); } }, 15000);
      sc.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
      sc.async = true;
      sc.onload = function () { if (done) return; done = true; clearTimeout(t); if (window.turnstile && typeof window.turnstile.render === 'function') res(window.turnstile); else { tsLoad = null; rej('load'); } };
      sc.onerror = function () { if (done) return; done = true; clearTimeout(t); tsLoad = null; sc.remove(); rej('load'); };
      document.head.appendChild(sc);
    });
    return tsLoad;
  }
  function tsGc() { if (!window.turnstile) return; tsW = tsW.filter(function (w) { if (w.box.isConnected) return true; try { window.turnstile.remove(w.id); } catch (e) { } w.waits = []; return false; }); }
  function tsMsg(form, key) { var m = form && form.querySelector('.fm'); if (m) { m.className = 'msg fm'; m.textContent = T(M[key]); m.hidden = false; } }
  function tsFresh(w) { return !!w.tok && Date.now() - w.at < TS_FRESH; }
  /* One widget per .ts box. Its token is cached until used (single use) or stale. */
  function tsWidget(ts, box, action) {
    for (var i = 0; i < tsW.length; i++) if (tsW[i].box === box) return tsW[i];
    var w = { box: box, form: box.closest('form') || box.parentNode, id: null, tok: '', at: 0, busy: false, dirty: false, inter: false, waits: [] };
    var done = function (ok, v) { w.busy = false; w.inter = false; var ws = w.waits; w.waits = []; for (var k = 0; k < ws.length; k++) ws[k](ok, v); };
    w.id = ts.render(box, {
      sitekey: TS_KEY, action: action, language: L === 'fr' ? 'fr' : 'en', theme: 'dark', size: 'flexible',
      appearance: 'interaction-only', execution: 'execute', 'refresh-expired': 'manual', 'response-field': false,
      callback: function (tok) { w.tok = tok; w.at = Date.now(); w.dirty = true; done(true, tok); },
      'error-callback': function () { w.tok = ''; w.dirty = true; done(false, 'failed'); return true; },
      'expired-callback': function () { w.tok = ''; w.dirty = true; done(false, 'expired'); },
      'timeout-callback': function () { w.tok = ''; w.dirty = true; done(false, 'expired'); },
      'before-interactive-callback': function () { w.inter = true; tsMsg(w.form, 'captchawait'); },
      'after-interactive-callback': function () { w.inter = false; }
    });
    w.run = function () {   /* start a challenge unless one is running; a used or failed widget is reset first */
      if (w.busy) return; w.busy = true; w.tok = '';
      try { if (w.dirty) { ts.reset(w.id); w.dirty = false; } ts.execute(box); } catch (e) { done(false, 'failed'); }
    };
    tsW.push(w);
    return w;
  }
  /* Background warm-up: never shows an error (errors are reported only if the visitor submits). */
  function tsWarm(form, action, n) {
    if (!TS_KEY || !form || !form.isConnected) return;
    var now = Date.now(); if (now - (form._tsAt || 0) < 4000) return; form._tsAt = now;
    tsReady().then(function (ts) {
      if (!form.isConnected) return;
      var bs = form.querySelectorAll('.ts');
      for (var i = 0; i < Math.min(n || 1, bs.length); i++) { var w = tsWidget(ts, bs[i], action); if (!tsFresh(w)) w.run(); }
    }).catch(function () { });
  }
  /* Warm up when the visitor focuses or fills (incl. password-manager autofill) one of the form's fields. */
  function tsArm(form, action, n) {
    if (!TS_KEY || !form) return;
    var go = function (e) { if (e.target && e.target.tagName === 'INPUT') tsWarm(form, action, n); };
    form.addEventListener('focusin', go); form.addEventListener('input', go);
  }
  /* Resolves with a token, or rejects with 'load' | 'failed' | 'expired' | 'timeout'. Never returns a used token.
     slot = which .ts box of the form (registration uses 0 for the Edge Function and 1 for the sign-up). */
  async function captcha(form, action, slot) {
    if (!TS_KEY) return '';
    var ts = await tsReady(), box = form.querySelectorAll('.ts')[slot || 0]; if (!box) throw 'failed';
    var w = tsWidget(ts, box, action);
    if (!tsFresh(w)) {
      await new Promise(function (res, rej) {
        var n = setTimeout(function () { if (!w.inter) tsMsg(form, 'captchabusy'); }, 2500);
        var t = setTimeout(function () { w.waits = w.waits.filter(function (x) { return x !== f; }); try { ts.reset(w.id); } catch (e) { } w.busy = false; w.dirty = false; rej('timeout'); }, 120000);
        var f = function (ok, v) { clearTimeout(n); clearTimeout(t); ok ? res(v) : rej(v); };
        w.waits.push(f); w.run();   /* joins a warm-up already in progress, or starts a new challenge */
      });
      if (!tsFresh(w)) throw 'expired';
    }
    var tok = w.tok; w.tok = ''; return tok;   /* single use */
  }
  function tsReset(form) {
    if (!TS_KEY || !window.turnstile || !form) return; var bs = form.querySelectorAll('.ts');
    for (var j = 0; j < bs.length; j++) for (var i = 0; i < tsW.length; i++) if (tsW[i].box === bs[j] && !tsW[i].busy) { try { window.turnstile.reset(tsW[i].id); } catch (e) { } tsW[i].tok = ''; tsW[i].dirty = false; }
  }
  function capKey(e) { return e === 'load' ? 'captchaload' : (e === 'expired' || e === 'timeout') ? 'captchaexp' : 'captcha'; }
  function capOpt(tok) { return TS_KEY ? { captchaToken: tok } : {}; }

  /* ---------- views ---------- */
  function paintLogin() {
    if (reason !== 'ok') return disabledView('login');
    if (verifying) return loading('login', 'verifying');
    var inv = REG_OPEN
      ? '<div class="alt card"><p>' + T(['New to Project Edge?', 'Nouveau chez Project Edge?']) + '</p><a class="btn" href="#register" id="mkacct">' + T(['Create an account', 'Créer un compte']) + '</a></div><p class="note">' + T(['Received an invitation? Use the link in your invitation email to activate your account.', 'Vous avez reçu une invitation? Utilisez le lien de votre courriel d’invitation pour activer votre compte.']) + '</p>'
      : '<p class="note">' + T(['Accounts are currently by invitation only. Public registration is not available. Use the link in your invitation email to activate your account.', 'Les comptes sont actuellement offerts sur invitation seulement. L’inscription publique n’est pas offerte. Utilisez le lien de votre courriel d’invitation pour activer votre compte.']) + '</p>';
    var h;
    if (mode === 'resend' && REG_OPEN) {
      h = head(['Resend confirmation email', 'Renvoyer le courriel de confirmation'], 0, ['Enter the email you registered with. If an unconfirmed account exists, we will send a new confirmation link.', 'Entrez le courriel utilisé pour l’inscription. Si un compte non confirmé existe, nous enverrons un nouveau lien de confirmation.']) + takeFlash() +
        '<form id="rsf" class="card" novalidate>' + field('rse', T(['Email', 'Courriel']), 'email', 'email') + tsBox('ts-rsf') + '<p class="msg fm" hidden role="status"></p><button class="btn p" type="submit">' + T(['Send confirmation link', 'Envoyer le lien de confirmation']) + '</button><button class="lnk" type="button" id="bk">' + T(['Back to log in', 'Retour à la connexion']) + '</button></form>';
    } else if (mode === 'forgot') {
      h = head(['Reset your password', 'Réinitialiser votre mot de passe'], 0, ['Enter your email and we will send a reset link if an account exists.', 'Entrez votre courriel et nous enverrons un lien de réinitialisation si un compte existe.']) + takeFlash() +
        '<form id="ff" class="card" novalidate>' + field('fe', T(['Email', 'Courriel']), 'email', 'email') + tsBox('ts-ff') + '<p class="msg fm" hidden role="status"></p><button class="btn p" type="submit">' + T(['Send reset link', 'Envoyer le lien']) + '</button><button class="lnk" type="button" id="bk">' + T(['Back to log in', 'Retour à la connexion']) + '</button></form>';
    } else {
      h = head(['Log in', 'Connexion']) + takeFlash() + inv +
        '<form id="lf" class="card" novalidate>' + field('le', T(['Email', 'Courriel']), 'email', 'username') + field('lp', T(['Password', 'Mot de passe']), 'password', 'current-password') + tsBox('ts-lf') + '<p class="msg fm" hidden role="status"></p><button class="btn p" type="submit">' + T(['Log in', 'Se connecter']) + '</button><button class="lnk" type="button" id="fg">' + T(['Forgot your password?', 'Mot de passe oublié?']) + '</button>' +
        (REG_OPEN ? '<button class="lnk" type="button" id="rs">' + T(['Didn’t get your confirmation email?', 'Vous n’avez pas reçu le courriel de confirmation?']) + '</button>' : '') + '</form>';
    }
    box('login').innerHTML = '<div class="auth">' + h + '</div>';
    var lf = Q('#lf'), ff = Q('#ff'), rsf = Q('#rsf');
    /* r4: switching between Log in / Forgot password / Resend removes the previous screen's page message. */
    var sw = function (m) { return function () { clearFlash(); mode = m; paint(); }; };
    if (lf) { lf.addEventListener('submit', doLogin); Q('#fg').onclick = sw('forgot'); if (Q('#rs')) Q('#rs').onclick = sw('resend'); tsArm(lf, 'login'); }
    if (ff) { ff.addEventListener('submit', doForgot); Q('#bk').onclick = sw('login'); tsArm(ff, 'reset'); }
    if (rsf) { rsf.addEventListener('submit', function (e) { e.preventDefault(); clearFlash(); var em = rsf.rse.value.trim(); if (!em) return setMsg(rsf, 'err', 'missing'); doResend(rsf, em); }); Q('#bk').onclick = sw('login'); tsArm(rsf, 'resend'); }
  }
  function paintConfirm() {
    if (reason !== 'ok') return disabledView('confirm');
    if (!pending) { box('confirm').innerHTML = ''; return; }
    var inv = pending.ty === 'invite', rec = pending.ty === 'recovery';
    box('confirm').innerHTML = '<div class="auth">' + head(inv ? ['Activate your account', 'Activer votre compte'] : rec ? ['Reset your password', 'Réinitialiser votre mot de passe'] : ['Confirm your email', 'Confirmer votre courriel'], 0,
      inv ? ['You have been invited to Project Edge. Continue to choose your password.', 'Vous êtes invité à Project Edge. Continuez pour choisir votre mot de passe.'] : rec ? ['Continue to choose a new password.', 'Continuez pour choisir un nouveau mot de passe.'] : ['Continue to confirm your email.', 'Continuez pour confirmer votre courriel.']) +
      '<form id="cfm" class="card"><p class="msg fm" hidden role="status"></p><button class="btn p" type="submit">' + T(['Continue', 'Continuer']) + '</button></form></div>';
    Q('#cfm').addEventListener('submit', doConfirm);
  }
  function paintReset() {
    if (reason !== 'ok') return disabledView('reset');
    if (!ready) return loading('reset');
    box('reset').innerHTML = '<div class="auth">' + head(['Choose your password', 'Choisissez votre mot de passe'], 0, ['Use at least ' + MIN_PW + ' characters. A long, unique passphrase is best.', 'Utilisez au moins ' + MIN_PW + ' caractères. Une longue phrase de passe unique est idéale.']) +
      '<form id="pf" class="card" novalidate>' + field('p1', T(['New password', 'Nouveau mot de passe']), 'password', 'new-password') + field('p2', T(['Confirm password', 'Confirmer le mot de passe']), 'password', 'new-password', true) + '<p class="msg fm" hidden role="status"></p><button class="btn p" type="submit">' + T(['Save password', 'Enregistrer le mot de passe']) + '</button></form></div>';
    Q('#pf').addEventListener('submit', doSetPw);
  }
  function paintAccount() {
    if (reason !== 'ok') return disabledView('account');
    if (!ready) return loading('account');
    if (!session) { box('account').innerHTML = ''; return; }
    var su = session.user || {};
    if (su.id && stat.uid !== su.id) { if (!stat.busy) loadStatus(su.id); return loading('account'); }
    if (stat.d && stat.d.status === 'pending') return paintComplete();
    if (stat.d && stat.d.status === 'ineligible') return paintIneligible();
    var loc = L === 'fr' ? 'fr-CA' : 'en-CA', u = session.user || {}, fmt = function (d) { try { return d ? new Date(d).toLocaleString(loc, { dateStyle: 'medium', timeStyle: 'short' }) : '—'; } catch (e) { return '—'; } };
    box('account').innerHTML = '<div class="auth">' + head(['Your account', 'Votre compte']) + takeFlash() +
      '<div class="card"><dl class="dl2"><dt>' + T(['Email', 'Courriel']) + '</dt><dd id="ae"></dd><dt>' + T(['Account created', 'Compte créé']) + '</dt><dd id="ac"></dd><dt>' + T(['Last sign-in', 'Dernière connexion']) + '</dt><dd id="al"></dd><dt>' + T(['Status', 'Statut']) + '</dt><dd id="ast"></dd></dl>' +
      tsBox('ts-acct') + '<p class="msg fm" hidden role="status"></p><button class="btn p" type="button" id="lo">' + T(['Log out', 'Se déconnecter']) + '</button> <button class="btn" type="button" id="rp">' + T(['Email me a password reset link', 'M’envoyer un lien de réinitialisation']) + '</button></div>' +
      '<p class="note">' + T(['To request access, correction or deletion of your information, email projectedgeca@gmail.com. See the ', 'Pour demander l’accès, la correction ou la suppression de vos renseignements, écrivez à projectedgeca@gmail.com. Voir la ']) + '<a class="ph" href="#privacy">' + T(['Privacy Policy', 'Politique de confidentialité']) + '</a>.</p></div>';
    Q('#ae').textContent = u.email || '—'; Q('#ac').textContent = fmt(u.created_at); Q('#al').textContent = fmt(u.last_sign_in_at);
    Q('#ast').textContent = statusText(stat.uid === u.id ? stat.d : null);
    Q('#lo').onclick = doLogout; Q('#rp').onclick = doAcctReset;
  }
  /* Account status comes from the SERVER (pe_my_account_status), never from user_metadata. */
  function statusText(d) {
    var tail = [' The Project Edge application has not launched and no subscription is active.', ' L’application Project Edge n’est pas lancée et aucun abonnement n’est actif.'];
    if (d && d.source === 'self_registration' && d.age_band === '14_17') return T(['Registered account. Age group: 14 to 17 (self-declared, not verified). Extra privacy protections apply and marketing emails are off.' + tail[0], 'Compte inscrit. Groupe d’âge : 14 à 17 ans (déclaré, non vérifié). Des protections supplémentaires de la vie privée s’appliquent et les courriels promotionnels sont désactivés.' + tail[1]]);
    if (d && d.source === 'self_registration' && d.age_band === '18_plus') return T(['Registered account. Age group: 18 or older (self-declared, not verified).' + tail[0], 'Compte inscrit. Groupe d’âge : 18 ans et plus (déclaré, non vérifié).' + tail[1]]);
    if (d && d.status === 'active' && d.age_band === '14_17') return T(['Invited early-access account. Age group: 14 to 17 (self-declared, not verified). Extra privacy protections apply and marketing emails are off.' + tail[0], 'Compte d’accès anticipé sur invitation. Groupe d’âge : 14 à 17 ans (déclaré, non vérifié). Des protections supplémentaires de la vie privée s’appliquent et les courriels promotionnels sont désactivés.' + tail[1]]);
    if (d && d.status === 'active' && d.age_band === '18_plus') return T(['Invited early-access account. Age group: 18 or older (self-declared, not verified).' + tail[0], 'Compte d’accès anticipé sur invitation. Groupe d’âge : 18 ans et plus (déclaré, non vérifié).' + tail[1]]);
    return T(['Invited early-access account.' + tail[0], 'Compte d’accès anticipé sur invitation.' + tail[1]]);
  }
  async function loadStatus(uid) {
    stat.busy = true; var d = null;
    try { var r = await sb.rpc('pe_my_account_status'); d = (!r.error && r.data && typeof r.data === 'object') ? r.data : null; } catch (e) { d = null; }
    stat.uid = uid; stat.d = d; stat.busy = false;
    if (session && session.user && session.user.id === uid) paint();
  }

  /* ---------- r3: complete a PENDING account (server-checked: pe_complete_eligibility) ---------- */
  function cmpHead(en, fr) { return '<div class="eyebrow">' + T(['COMPLETE YOUR ACCOUNT', 'COMPLÉTER VOTRE COMPTE']) + '</div><h1 tabindex="-1">' + T([en, fr]) + '</h1><p class="sub">' + T(['Step ' + cmp.step + ' of 2', 'Étape ' + cmp.step + ' de 2']) + '</p>'; }
  function saveCmp() {
    var f = Q('#cf'); if (!f || f.getAttribute('data-step') !== String(cmp.step)) return;
    var g = function (n) { return f.elements[n]; };
    if (g('c_d')) { cmp.d = g('c_d').value; cmp.m = g('c_m').value; cmp.y = g('c_y').value; }
    if (g('c_t')) { cmp.terms = g('c_t').checked; cmp.privacy = g('c_pv').checked; cmp.mkt = !!(g('c_mk') && g('c_mk').checked); }
  }
  function paintComplete() {
    saveCmp();
    var h, yr = new Date().getFullYear();
    if (cmp.step === 1) {
      var mo = T([['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'], ['janvier', 'février', 'mars', 'avril', 'mai', 'juin', 'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre']]), mh = '<option value="">' + T(['Month', 'Mois']) + '</option>';
      for (var k = 0; k < 12; k++) mh += '<option value="' + (k + 1) + '"' + (String(k + 1) === cmp.m ? ' selected' : '') + '>' + mo[k] + '</option>';
      var dd = '<div><label for="c_d">' + T(['Day', 'Jour']) + '</label><select id="c_d" name="c_d" autocomplete="off">' + opts(1, 31, cmp.d, T(['Day', 'Jour'])) + '</select></div>',
        mm = '<div><label for="c_m">' + T(['Month', 'Mois']) + '</label><select id="c_m" name="c_m" autocomplete="off">' + mh + '</select></div>';
      h = cmpHead('One more step before you continue', 'Une dernière étape avant de continuer') +
        '<form id="cf" class="card" novalidate data-step="1"><div class="why">' + si('shield') + '<div><p><strong>' + T(['Why we ask', 'Pourquoi nous le demandons']) + '</strong></p><p>' + T(['Your account was created by invitation or before our current rules. To keep it, we need to know your age group and you need to accept our current Terms of Service and Privacy Policy. Accounts are not available to children under 14 for now.', 'Votre compte a été créé sur invitation ou avant nos règles actuelles. Pour le conserver, nous devons connaître votre groupe d’âge et vous devez accepter nos Conditions d’utilisation et notre Politique de confidentialité actuelles. Les comptes ne sont pas offerts aux enfants de moins de 14 ans pour le moment.']) + '</p><p>' + T(['Your date of birth stays in this browser. We keep only your age group (14–17 or 18+), self-declared and not verified.', 'Votre date de naissance reste dans ce navigateur. Nous conservons seulement votre groupe d’âge (14 à 17 ans ou 18 ans et plus), déclaré et non vérifié.']) + '</p></div></div>' +
        '<fieldset><legend>' + T(['Date of birth', 'Date de naissance']) + '</legend><div class="dobg">' + (L === 'fr' ? dd + mm : mm + dd) +
        '<div><label for="c_y">' + T(['Year', 'Année']) + '</label><select id="c_y" name="c_y" autocomplete="off">' + opts(yr, yr - 110, cmp.y, T(['Year', 'Année'])) + '</select></div></div></fieldset>' +
        '<p class="msg fm" hidden role="status"></p><div class="row2"><button class="btn p" type="submit">' + T(['Continue', 'Continuer']) + '</button><button class="btn" type="button" id="clo">' + T(['Log out', 'Se déconnecter']) + '</button></div></form>';
    } else if (cmp.step === 3) {
      h = cmpHead('Please confirm', 'Veuillez confirmer') +
        '<form id="cf" class="card" novalidate data-step="3"><div class="why">' + si('stop') + '<div><p>' + T(['Based on this date of birth, you are under 14. Project Edge accounts are not available to people under 14 yet.', 'Selon cette date de naissance, vous avez moins de 14 ans. Les comptes Project Edge ne sont pas encore offerts aux personnes de moins de 14 ans.']) + '</p><p>' + T(['If you confirm, your account will be closed and deleted within about 24 hours. Your date of birth is not sent or saved.', 'Si vous confirmez, votre compte sera fermé et supprimé dans un délai d’environ 24 heures. Votre date de naissance n’est ni transmise ni enregistrée.']) + '</p></div></div>' +
        '<p class="msg fm" hidden role="status"></p><div class="row2"><button class="btn p" type="submit">' + T(['Confirm', 'Confirmer']) + '</button><button class="btn" type="button" id="cbk">' + T(['Change the date', 'Modifier la date']) + '</button></div></form>';
    } else {
      var teen = cmp.band === '14_17', adult = cmp.band === '18_plus', vl = T(LEGAL.label);
      h = cmpHead('Terms and privacy', 'Conditions et confidentialité') +
        '<form id="cf" class="card" novalidate data-step="2">' + (teen
          ? '<div class="why">' + si('lock') + '<div><p><strong>' + T(['Because you are 14 to 17:', 'Comme vous avez de 14 à 17 ans :']) + '</strong></p><ul class="ul2"><li>' + T(['Marketing emails are not offered.', 'Les courriels promotionnels ne sont pas offerts.']) + '</li><li>' + T(['No targeted advertising. Your account is private.', 'Aucune publicité ciblée. Votre compte est privé.']) + '</li><li>' + T(['We recommend reading the Terms and Privacy Policy with a parent or guardian.', 'Nous vous recommandons de lire les Conditions et la Politique de confidentialité avec un parent ou un tuteur.']) + '</li></ul></div></div>'
          : '<div class="why">' + si('check') + '<div><p>' + T(['You are 18 or older, so the standard account rules apply.', 'Vous avez 18 ans ou plus : les règles standard des comptes s’appliquent.']) + '</p></div></div>') +
        '<p class="note">' + T(['Your age group is self-declared. Project Edge does not verify it at this stage.', 'Votre groupe d’âge est déclaré par vous. Project Edge ne le vérifie pas à cette étape.']) + '</p>' +
        '<ul class="docs"><li>' + si('doc') + '<a href="#terms" target="_blank" rel="noopener">' + T(['Terms of Service', 'Conditions d’utilisation']) + '</a><span>' + T(['Version: ', 'Version : ']) + vl + '</span></li><li>' + si('doc') + '<a href="#privacy" target="_blank" rel="noopener">' + T(['Privacy Policy', 'Politique de confidentialité']) + '</a><span>' + T(['Version: ', 'Version : ']) + vl + '</span></li></ul>' +
        '<label class="chk" for="c_t"><input type="checkbox" id="c_t" name="c_t"' + (cmp.terms ? ' checked' : '') + '><span>' + T(['I have read and agree to the Terms of Service. (Required)', 'J’ai lu et j’accepte les Conditions d’utilisation. (Obligatoire)']) + '</span></label>' +
        '<label class="chk" for="c_pv"><input type="checkbox" id="c_pv" name="c_pv"' + (cmp.privacy ? ' checked' : '') + '><span>' + T(['I have read the Privacy Policy and agree to the collection and use of my information as it describes. (Required)', 'J’ai lu la Politique de confidentialité et j’accepte la collecte et l’utilisation de mes renseignements telles qu’elle les décrit. (Obligatoire)']) + '</span></label>' +
        (adult ? '<label class="chk" for="c_mk"><input type="checkbox" id="c_mk" name="c_mk"' + (cmp.mkt ? ' checked' : '') + '><span>' + T(['Optional: email me occasional Project Edge news and offers. I can unsubscribe at any time.', 'Facultatif : m’envoyer à l’occasion des nouvelles et des offres de Project Edge par courriel. Je peux me désabonner en tout temps.']) + '</span></label>' : '') +
        '<p class="msg fm" hidden role="status"></p><div class="row2"><button class="btn p" type="submit">' + T(['Complete my account', 'Compléter mon compte']) + '</button><button class="btn" type="button" id="cbk">' + T(['Back', 'Retour']) + '</button></div></form>';
    }
    box('account').innerHTML = '<div class="auth reg">' + takeFlash() + h + '</div>';
    var f = Q('#cf'); f.addEventListener('submit', doComplete);
    if (Q('#clo')) Q('#clo').onclick = doLogout;
    if (Q('#cbk')) Q('#cbk').onclick = function () { saveCmp(); cmp.step = 1; cmp.band = ''; cmp.focus = true; paint(); };
    if (cmp.focus && cur() === 'account') { cmp.focus = false; var h1 = Q('#account h1'); if (h1) h1.focus(); }
  }
  function paintIneligible() {
    box('account').innerHTML = '<div class="auth">' + '<div class="eyebrow">' + T(['ACCOUNT', 'COMPTE']) + '</div><h1 tabindex="-1">' + T(['This account is closed', 'Ce compte est fermé']) + '</h1>' +
      '<div class="card"><div class="why">' + si('stop') + '<div><p>' + T(['Project Edge accounts are not available to people under 14 yet. This account will be deleted within about 24 hours.', 'Les comptes Project Edge ne sont pas encore offerts aux personnes de moins de 14 ans. Ce compte sera supprimé dans un délai d’environ 24 heures.']) + '</p></div></div>' +
      '<p class="note">' + T(['Questions? A parent or guardian can write to projectedgeca@gmail.com.', 'Des questions? Un parent ou un tuteur peut écrire à projectedgeca@gmail.com.']) + '</p><div class="row2"><button class="btn p" type="button" id="clo">' + T(['Log out', 'Se déconnecter']) + '</button></div></div></div>';
    Q('#clo').onclick = doLogout;
  }
  var CMP_ERR = { pe_terms_outdated: 'termsold', pe_consent_required: 'needconsent' };
  async function doComplete(e) {
    e.preventDefault(); var f = e.target; saveCmp();
    var fail = function (key, id) { f.setAttribute('data-step', String(cmp.step)); var x = f.querySelectorAll('[aria-invalid]'); for (var i = 0; i < x.length; i++) x[i].removeAttribute('aria-invalid'); setMsg(f, 'err', key); var el = id && document.getElementById(id); if (el) { el.setAttribute('aria-invalid', 'true'); el.focus(); } };
    if (cmp.step === 1) {
      if (!cmp.d || !cmp.m || !cmp.y) return fail('dobmissing', !cmp.d ? 'c_d' : !cmp.m ? 'c_m' : 'c_y');
      var d = +cmp.d, m = +cmp.m, y = +cmp.y, dt = new Date(y, m - 1, d), now = new Date();
      if (dt.getFullYear() !== y || dt.getMonth() !== m - 1 || dt.getDate() !== d) return fail('dobinvalid', 'c_d');
      var age = now.getFullYear() - y - ((now.getMonth() < m - 1 || (now.getMonth() === m - 1 && now.getDate() < d)) ? 1 : 0);
      if (dt > now || age > 110) return fail('dobinvalid', 'c_y');
      f.setAttribute('data-step', 'done'); cmp.d = cmp.m = cmp.y = ''; d = m = y = dt = null;   /* date of birth discarded */
      if (age < 14) { cmp.step = 3; cmp.band = ''; } else { cmp.band = age < 18 ? '14_17' : '18_plus'; cmp.step = 2; }
      cmp.focus = true; return paint();
    }
    var band = cmp.step === 3 ? 'under_14' : cmp.band;
    if (cmp.step === 2) {
      if (!cmp.terms) return fail('needconsent', 'c_t');
      if (!cmp.privacy) return fail('needconsent', 'c_pv');
    }
    busy(f, true);
    try {
      var r = await sb.rpc('pe_complete_eligibility', { p_age_band: band, p_terms_version: LEGAL.terms, p_privacy_version: LEGAL.privacy, p_accept_terms: cmp.step === 2 && cmp.terms, p_accept_privacy: cmp.step === 2 && cmp.privacy, p_marketing: band === '18_plus' && cmp.mkt });
      if (r.error) {
        var msg = String((r.error && r.error.message) || '');
        if (/pe_not_pending/.test(msg)) { stat.uid = ''; cmp = newCmp(); return paint(); }
        f.setAttribute('data-step', String(cmp.step)); setMsg(f, 'err', CMP_ERR[msg] || errKey(r.error)); return;
      }
      stat.d = (r.data && typeof r.data === 'object') ? r.data : null; stat.uid = session.user.id;
      cmp = newCmp(); if (stat.d && stat.d.status === 'active') setFlash('cmpdone', 'account'); paint();
    } catch (x) { f.setAttribute('data-step', String(cmp.step)); setMsg(f, 'err', 'network'); } finally { busy(f, false); }
  }

  /* ---------- Phase 1.2: registration (5 screens + confirmation link) ---------- */
  var SI = {
    shield: '<path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.3-7.5 9.5-4.3-1.2-7.5-4.9-7.5-9.5V6z"/><path d="M9 12l2.2 2.2L15.5 10"/>',
    lock: '<rect x="5" y="10.5" width="14" height="10" rx="2.2"/><path d="M8.5 10.5V7.8a3.5 3.5 0 0 1 7 0v2.7"/><path d="M12 14.6v2"/>',
    mail: '<rect x="3" y="5.5" width="18" height="13" rx="2.2"/><path d="M3.8 7l8.2 6 8.2-6"/>',
    stop: '<circle cx="12" cy="12" r="8.8"/><path d="M8 12h8"/>',
    doc: '<path d="M7 3.5h7l4 4V20a.5.5 0 0 1-.5.5h-10.5A.5.5 0 0 1 6.5 20V4a.5.5 0 0 1 .5-.5z"/><path d="M14 3.5V8h4M9.5 12.5h5M9.5 16h5"/>',
    check: '<circle cx="12" cy="12" r="8.8"/><path d="M8.2 12.2l2.6 2.6 5-5.2"/>'
  };
  function si(n) { return '<svg class="ai" viewBox="0 0 24 24" aria-hidden="true" focusable="false">' + SI[n] + '</svg>'; }
  function steps() {
    var S = [['Age', 'Âge'], ['Eligibility', 'Admissibilité'], ['Account', 'Compte'], ['Terms', 'Conditions'], ['Email', 'Courriel']], h = '<ol class="rsteps" aria-label="' + T(['Registration steps', 'Étapes de l’inscription']) + '">';
    for (var i = 0; i < S.length; i++) {
      var n = i + 1, st = n === reg.step ? ' class="on" aria-current="step"' : (n < reg.step ? ' class="done"' : '');
      h += '<li' + st + '><span class="n" aria-hidden="true">' + n + '</span><span class="l">' + T(S[i]) + '</span></li>';
    }
    return h + '</ol>';
  }
  function stepHead(en, fr) { return '<div class="eyebrow">' + T(['CREATE AN ACCOUNT', 'CRÉER UN COMPTE']) + '</div><h1 tabindex="-1">' + T([en, fr]) + '</h1><p class="sub">' + T(['Step ' + reg.step + ' of 5', 'Étape ' + reg.step + ' de 5']) + '</p>' + steps(); }
  function navBtns(back) { return '<p class="msg fm" hidden role="status"></p><div class="row2"><button class="btn p" type="submit">' + T(['Continue', 'Continuer']) + '</button>' + (back ? '<button class="btn" type="button" data-rg="back">' + T(['Back', 'Retour']) + '</button>' : '') + '</div>'; }
  function opts(from, to, sel, lab) { var h = '<option value="">' + lab + '</option>'; if (from <= to) { for (var i = from; i <= to; i++) h += '<option value="' + i + '"' + (String(i) === sel ? ' selected' : '') + '>' + i + '</option>'; } else { for (var j = from; j >= to; j--) h += '<option value="' + j + '"' + (String(j) === sel ? ' selected' : '') + '>' + j + '</option>'; } return h; }
  function saveReg() {
    var f = Q('#rg'); if (!f || f.getAttribute('data-step') !== String(reg.step)) return;
    var g = function (n) { return f.elements[n]; };
    if (g('r_d')) { reg.d = g('r_d').value; reg.m = g('r_m').value; reg.y = g('r_y').value; }
    if (g('r_em')) { reg.email = g('r_em').value; reg.p1 = g('r_p1').value; reg.p2 = g('r_p2').value; }
    if (g('r_t')) { reg.terms = g('r_t').checked; reg.privacy = g('r_pv').checked; reg.mkt = !!(g('r_mk') && g('r_mk').checked); }
  }
  function bad(f, key, id) {
    f.setAttribute('data-step', String(reg.step));
    var x = f.querySelectorAll('[aria-invalid]'); for (var i = 0; i < x.length; i++) x[i].removeAttribute('aria-invalid');
    setMsg(f, 'err', key);
    var el = id && document.getElementById(id); if (el) { el.setAttribute('aria-invalid', 'true'); el.focus(); }
  }
  function paintRegister() {
    var b = box('register'); if (!b) return;
    if (reason !== 'ok') return disabledView('register');
    if (!ready) return loading('register');
    saveReg();
    var h, yr = new Date().getFullYear();
    if (!REG_OPEN) {
      h = '<div class="eyebrow">' + T(['CREATE AN ACCOUNT', 'CRÉER UN COMPTE']) + '</div><h1 tabindex="-1">' + T(['Registration is not open yet', 'L’inscription n’est pas encore ouverte']) + '</h1><div class="card"><p>' + T(M.regclosed) + '</p><p class="note">' + T(['Questions? Email projectedgeca@gmail.com.', 'Des questions? Écrivez à projectedgeca@gmail.com.']) + '</p><div class="row2"><a class="btn p" href="#login">' + T(['Back to log in', 'Retour à la connexion']) + '</a></div></div>';
    } else if (reg.blocked) {
      h = '<div class="eyebrow">' + T(['CREATE AN ACCOUNT', 'CRÉER UN COMPTE']) + '</div><h1 tabindex="-1">' + T(['We can’t create your account yet', 'Nous ne pouvons pas encore créer votre compte']) + '</h1>' +
        '<div class="card"><div class="why">' + si('stop') + '<div><p>' + T(['Project Edge accounts are not available to people under 14 yet. We are working on a way for a parent or guardian to give verified consent before younger players can join.', 'Les comptes Project Edge ne sont pas encore offerts aux personnes de moins de 14 ans. Nous travaillons à une façon pour un parent ou un tuteur de donner un consentement vérifié avant que les plus jeunes joueurs puissent s’inscrire.']) + '</p></div></div>' +
        '<p>' + T(['Nothing you entered has been sent or saved.', 'Rien de ce que vous avez entré n’a été transmis ni enregistré.']) + '</p><p class="note">' + T(['Parents and guardians can learn more on our FAQ page or by writing to projectedgeca@gmail.com.', 'Les parents et tuteurs peuvent en savoir plus dans notre FAQ ou en écrivant à projectedgeca@gmail.com.']) + '</p>' +
        '<div class="row2"><a class="btn p" href="#home">' + T(['Back to home', 'Retour à l’accueil']) + '</a></div></div>';
    } else if (reg.step === 1) {
      var mo = T([['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'], ['janvier', 'février', 'mars', 'avril', 'mai', 'juin', 'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre']]), mh = '<option value="">' + T(['Month', 'Mois']) + '</option>';
      for (var k = 0; k < 12; k++) mh += '<option value="' + (k + 1) + '"' + (String(k + 1) === reg.m ? ' selected' : '') + '>' + mo[k] + '</option>';
      h = stepHead('How old are you?', 'Quel âge avez-vous?') +
        '<form id="rg" class="card" novalidate data-step="' + reg.step + '"><div class="why">' + si('shield') + '<div><p><strong>' + T(['Why we ask first', 'Pourquoi nous le demandons d’abord']) + '</strong></p><p>' + T(['Before we ask for anything else, we need to know whether you can create an account. Accounts are not available to children under 14 for now, and players aged 14 to 17 get extra privacy protections.', 'Avant de vous demander quoi que ce soit d’autre, nous devons savoir si vous pouvez créer un compte. Les comptes ne sont pas offerts aux enfants de moins de 14 ans pour le moment, et les joueurs de 14 à 17 ans bénéficient de protections supplémentaires de la vie privée.']) + '</p><p>' + T(['Your date of birth stays in this browser. It is not sent to Project Edge or stored. If you create an account, we keep only your age group (14–17 or 18+).', 'Votre date de naissance reste dans ce navigateur. Elle n’est ni transmise à Project Edge ni conservée. Si vous créez un compte, nous conservons seulement votre groupe d’âge (14 à 17 ans ou 18 ans et plus).']) + '</p></div></div>' +
        '<fieldset><legend>' + T(['Date of birth', 'Date de naissance']) + '</legend><div class="dobg">' +
        (L === 'fr'
          ? '<div><label for="r_d">' + T(['Day', 'Jour']) + '</label><select id="r_d" name="r_d" autocomplete="off">' + opts(1, 31, reg.d, T(['Day', 'Jour'])) + '</select></div><div><label for="r_m">' + T(['Month', 'Mois']) + '</label><select id="r_m" name="r_m" autocomplete="off">' + mh + '</select></div>'
          : '<div><label for="r_m">' + T(['Month', 'Mois']) + '</label><select id="r_m" name="r_m" autocomplete="off">' + mh + '</select></div><div><label for="r_d">' + T(['Day', 'Jour']) + '</label><select id="r_d" name="r_d" autocomplete="off">' + opts(1, 31, reg.d, T(['Day', 'Jour'])) + '</select></div>') +
        '<div><label for="r_y">' + T(['Year', 'Année']) + '</label><select id="r_y" name="r_y" autocomplete="off">' + opts(yr, yr - 110, reg.y, T(['Year', 'Année'])) + '</select></div></div></fieldset>' +
        navBtns(false) + '<a class="lnk" href="#login">' + T(['Already have an account? Log in', 'Vous avez déjà un compte? Connectez-vous']) + '</a></form>';
    } else if (reg.step === 2) {
      var teen = reg.band === '14_17';
      h = stepHead(teen ? 'You can create an account, with extra protections' : 'You can create an account', teen ? 'Vous pouvez créer un compte, avec des protections supplémentaires' : 'Vous pouvez créer un compte') +
        '<form id="rg" class="card" novalidate data-step="' + reg.step + '">' + (teen
          ? '<div class="why">' + si('lock') + '<div><p><strong>' + T(['Because you are 14 to 17:', 'Comme vous avez de 14 à 17 ans :']) + '</strong></p><ul class="ul2"><li>' + T(['We ask only for your email address and a password. No name, photos, hockey videos, health or nutrition information.', 'Nous demandons seulement votre adresse courriel et un mot de passe. Aucun nom, aucune photo ou vidéo de hockey, aucun renseignement sur la santé ou la nutrition.']) + '</li><li>' + T(['Marketing emails are not offered.', 'Les courriels promotionnels ne sont pas offerts.']) + '</li><li>' + T(['No targeted advertising. Your account is private.', 'Aucune publicité ciblée. Votre compte est privé.']) + '</li><li>' + T(['We recommend reading the Terms and Privacy Policy with a parent or guardian.', 'Nous vous recommandons de lire les Conditions et la Politique de confidentialité avec un parent ou un tuteur.']) + '</li></ul></div></div>'
          : '<div class="why">' + si('check') + '<div><p>' + T(['You are 18 or older, so the standard account rules apply.', 'Vous avez 18 ans ou plus : les règles standard des comptes s’appliquent.']) + '</p></div></div>') +
        '<p class="note">' + T(['Your age group is based on the date of birth you entered (self-declared). Project Edge does not verify it at this stage.', 'Votre groupe d’âge est établi à partir de la date de naissance que vous avez entrée (déclaration). Project Edge ne la vérifie pas à cette étape.']) + '</p>' + navBtns(true) + '</form>';
    } else if (reg.step === 3) {
      h = stepHead('Your account details', 'Les détails de votre compte') +
        '<form id="rg" class="card" novalidate data-step="' + reg.step + '">' + field('r_em', T(['Email', 'Courriel']), 'email', 'email') +
        field('r_p1', T(['Password', 'Mot de passe']), 'password', 'new-password') + '<p class="hint" id="r_ph">' + T(['At least ' + MIN_PW + ' characters. A long, unique passphrase is best.', 'Au moins ' + MIN_PW + ' caractères. Une longue phrase de passe unique est idéale.']) + '</p>' +
        field('r_p2', T(['Confirm password', 'Confirmer le mot de passe']), 'password', 'new-password', true) +
        '<p class="note">' + T(['We don’t ask for your name. Your password is sent only to our authentication provider and is never visible to Project Edge.', 'Nous ne demandons pas votre nom. Votre mot de passe est transmis seulement à notre fournisseur d’authentification et n’est jamais visible par Project Edge.']) + '</p>' + navBtns(true) + '</form>';
    } else if (reg.step === 4) {
      var adult = reg.band === '18_plus', vl = T(LEGAL.label);
      h = stepHead('Terms and privacy', 'Conditions et confidentialité') +
        '<form id="rg" class="card" novalidate data-step="' + reg.step + '"><p>' + T(['Please read these documents before creating your account (they open in a new tab).', 'Veuillez lire ces documents avant de créer votre compte (ils s’ouvrent dans un nouvel onglet).']) + '</p>' +
        '<ul class="docs"><li>' + si('doc') + '<a href="#terms" target="_blank" rel="noopener">' + T(['Terms of Service', 'Conditions d’utilisation']) + '</a><span>' + T(['Version: ', 'Version : ']) + vl + '</span></li><li>' + si('doc') + '<a href="#privacy" target="_blank" rel="noopener">' + T(['Privacy Policy', 'Politique de confidentialité']) + '</a><span>' + T(['Version: ', 'Version : ']) + vl + '</span></li></ul>' +
        '<label class="chk" for="r_t"><input type="checkbox" id="r_t" name="r_t"' + (reg.terms ? ' checked' : '') + '><span>' + T(['I have read and agree to the Terms of Service. (Required)', 'J’ai lu et j’accepte les Conditions d’utilisation. (Obligatoire)']) + '</span></label>' +
        '<label class="chk" for="r_pv"><input type="checkbox" id="r_pv" name="r_pv"' + (reg.privacy ? ' checked' : '') + '><span>' + T(['I have read the Privacy Policy and agree to the collection and use of my information as it describes. (Required)', 'J’ai lu la Politique de confidentialité et j’accepte la collecte et l’utilisation de mes renseignements telles qu’elle les décrit. (Obligatoire)']) + '</span></label>' +
        (adult ? '<label class="chk" for="r_mk"><input type="checkbox" id="r_mk" name="r_mk"' + (reg.mkt ? ' checked' : '') + '><span>' + T(['Optional: email me occasional Project Edge news and offers. I can unsubscribe at any time. This is not required to create an account.', 'Facultatif : m’envoyer à l’occasion des nouvelles et des offres de Project Edge par courriel. Je peux me désabonner en tout temps. Ce n’est pas obligatoire pour créer un compte.']) + '</span></label>'
          : '<p class="note">' + T(['Marketing emails are not offered to users under 18.', 'Les courriels promotionnels ne sont pas offerts aux utilisateurs de moins de 18 ans.']) + '</p>') +
        '<p class="note">' + T(['No payment information is requested. Creating an account does not start a subscription or a free trial.', 'Aucun renseignement de paiement n’est demandé. La création d’un compte ne démarre ni abonnement ni essai gratuit.']) + '</p>' +
        tsBox('ts-reg') + tsBox('ts-reg2') + '<p class="msg fm" hidden role="status"></p><div class="row2"><button class="btn p" type="submit">' + T(['Create my account', 'Créer mon compte']) + '</button><button class="btn" type="button" data-rg="back">' + T(['Back', 'Retour']) + '</button></div></form>';
    } else {
      h = stepHead('Check your email', 'Vérifiez vos courriels') +
        '<form id="rg" class="card" novalidate data-step="' + reg.step + '"><div class="why">' + si('mail') + '<div><p>' + T(['If this address can be used for a new Project Edge account, we have sent a confirmation link to:', 'Si cette adresse peut servir à un nouveau compte Project Edge, nous avons envoyé un lien de confirmation à :']) + '</p><p><strong id="r_to"></strong></p></div></div>' +
        '<p>' + T(['Open the link in this same browser to activate your account. The link expires after a limited time. Check your spam folder if you don’t see it.', 'Ouvrez le lien dans ce même navigateur pour activer votre compte. Le lien expire après un délai limité. Vérifiez vos courriels indésirables si vous ne le voyez pas.']) + '</p>' +
        tsBox('ts-reg5') + '<p class="msg fm" hidden role="status"></p><div class="row2"><button class="btn p" type="submit">' + T(['Resend confirmation email', 'Renvoyer le courriel de confirmation']) + '</button><button class="btn" type="button" data-rg="email">' + T(['Use a different email', 'Utiliser un autre courriel']) + '</button></div><a class="lnk" href="#login">' + T(['Back to log in', 'Retour à la connexion']) + '</a></form>';
    }
    b.innerHTML = '<div class="auth reg">' + h + '</div>';
    var f = Q('#rg');
    if (f) {
      f.addEventListener('submit', doRegister);
      if (f.elements.r_em) { f.elements.r_em.value = reg.email; f.elements.r_p1.value = reg.p1; f.elements.r_p2.value = reg.p2; f.elements.r_p1.setAttribute('aria-describedby', 'r_ph'); }
      if (Q('#r_to')) Q('#r_to').textContent = reg.sentTo;
      var bk = f.querySelector('[data-rg=back]'); if (bk) bk.onclick = function () { saveReg(); hidePw(f); reg.step = reg.step === 2 ? 1 : reg.step - 1; if (reg.step === 1) reg.band = ''; reg.focus = true; paint(); };
      var de = f.querySelector('[data-rg=email]'); if (de) de.onclick = function () { reg.step = 3; reg.focus = true; paint(); };
    }
    if (f && REG_OPEN && reg.step === 4) { tsArm(f, 'register', 2); if (cur() === 'register') tsWarm(f, 'register', 2); }
    if (reg.focus && cur() === 'register') { reg.focus = false; var h1 = Q('#register h1'); if (h1) h1.focus(); }
  }

  /* r4: also collects widgets of forms that were just replaced (avoids keeping orphaned Turnstile widgets). */
  function paint() { tsGc(); setNav(); paintLogin(); paintConfirm(); paintReset(); paintAccount(); paintRegister(); tsGc(); if (window.fixH) fixH(); }

  /* ---------- actions (all call the real Supabase Auth API) ---------- */
  async function doLogin(e) {
    e.preventDefault(); clearFlash(); var f = e.target, em = f.le.value.trim(), pw = f.lp.value; hidePw(f);
    if (Date.now() < lockUntil) return setMsg(f, 'err', 'locked');
    if (!em || !pw) return setMsg(f, 'err', 'missing');
    busy(f, true);
    try {
      var tok; try { tok = await captcha(f, 'login'); } catch (ce) { setMsg(f, 'err', capKey(ce)); return; }
      var r = await sb.auth.signInWithPassword({ email: em, password: pw, options: capOpt(tok) });
      if (r.error && errKey(r.error) === 'captcha') { setMsg(f, 'err', 'captcha'); }
      else if (r.error) { var now = Date.now(); fails = fails.filter(function (x) { return now - x < 60000; }); fails.push(now); if (fails.length >= 5) { lockUntil = now + 30000; fails = []; } setMsg(f, 'err', errKey(r.error)); }
      else { f.reset(); fails = []; session = r.data.session; go('#account'); }
    } catch (x) { setMsg(f, 'err', 'network'); } finally { tsReset(f); busy(f, false); }
  }
  async function doForgot(e) {
    e.preventDefault(); clearFlash(); var f = e.target, em = f.fe.value.trim(); if (!em) return setMsg(f, 'err', 'missing');
    busy(f, true);
    try {
      var tok; try { tok = await captcha(f, 'reset'); } catch (ce) { setMsg(f, 'err', capKey(ce)); return; }
      markRecovery();
      var r = await sb.auth.resetPasswordForEmail(em, Object.assign({ redirectTo: location.origin + '/' }, capOpt(tok))), k = r.error ? errKey(r.error) : 'sent';
      setMsg(f, (k === 'sent' || k === 'generic' || k === 'cred') ? 'good' : 'err', (k === 'sent' || k === 'generic' || k === 'cred') ? 'sent' : k);
    } catch (x) { setMsg(f, 'err', 'network'); } finally { tsReset(f); busy(f, false); }
  }
  async function doConfirm(e) {
    e.preventDefault(); var f = e.target; if (!pending) return; busy(f, true);
    try {
      var r = await sb.auth.verifyOtp({ token_hash: pending.th, type: pending.ty });
      if (r.error || !r.data || !r.data.session) { setMsg(f, 'err', r.error ? errKey(r.error) : 'expired'); }
      else { var t2 = pending.ty; pending = null; session = r.data.session; if (t2 === 'signup' || t2 === 'email') { takeSignup(); reg = newReg(); setFlash('confirmed', 'account'); } go(t2 === 'invite' || t2 === 'recovery' ? '#reset' : '#account'); }
    } catch (x) { setMsg(f, 'err', 'network'); } finally { busy(f, false); }
  }
  async function doSetPw(e) {
    e.preventDefault(); var f = e.target, a = f.p1.value, b = f.p2.value; hidePw(f);
    if (!a || !b) return setMsg(f, 'err', 'missing'); if (a.length < MIN_PW) return setMsg(f, 'err', 'short'); if (a !== b) return setMsg(f, 'err', 'nomatch');
    busy(f, true);
    try {
      var r = await sb.auth.updateUser({ password: a });
      if (r.error) setMsg(f, 'err', errKey(r.error)); else { f.reset(); setFlash('pwset', 'account'); go('#account'); }
    } catch (x) { setMsg(f, 'err', 'network'); } finally { busy(f, false); }
  }
  var TICKET_ERR = { captcha_missing: 'captcha', captcha_failed: 'captcha', captcha_expired: 'captchaexp', captcha_unavailable: 'captchasrv', rate_limited: 'rate',
    registration_closed: 'regclosed', terms_outdated: 'termsold', consent_required: 'needconsent', client_ip_unavailable: 'srvdown' };
  async function getTicket(tok) {
    var ctl = typeof AbortController === 'function' ? new AbortController() : null, tm = ctl ? setTimeout(function () { ctl.abort(); }, 20000) : 0;
    try {
      var r = await fetch(TICKET_URL, { method: 'POST', credentials: 'omit', cache: 'no-store', signal: ctl ? ctl.signal : undefined,
        headers: { 'Content-Type': 'application/json', 'apikey': String(C.SUPABASE_PUBLISHABLE_KEY).trim() },
        body: JSON.stringify({ captcha_token: tok, age_band: reg.band, terms_version: LEGAL.terms, privacy_version: LEGAL.privacy, accept_terms: true, accept_privacy: true, marketing: reg.band === '18_plus' && reg.mkt }) });
      var j = null; try { j = await r.json(); } catch (e) { j = null; }
      if (r.ok && j && typeof j.ticket === 'string' && /^[0-9a-f]{64}$/.test(j.ticket)) return { ticket: j.ticket };
      if (r.status === 404) return { err: 'regclosed' };
      return { err: (j && TICKET_ERR[j.error]) || 'regfail' };
    } catch (x) { return { err: 'network' }; } finally { if (tm) clearTimeout(tm); }
  }
  async function doRegister(e) {
    e.preventDefault(); var f = e.target; saveReg(); hidePw(f);
    f.setAttribute('data-step', 'done'); /* the old form must never be read back into memory after this point */
    var keep = function () { f.setAttribute('data-step', String(reg.step)); };
    if (reg.step === 1) {
      if (!reg.d || !reg.m || !reg.y) return bad(f, 'dobmissing', !reg.d ? 'r_d' : !reg.m ? 'r_m' : 'r_y');
      var d = +reg.d, m = +reg.m, y = +reg.y, dt = new Date(y, m - 1, d), now = new Date();
      if (dt.getFullYear() !== y || dt.getMonth() !== m - 1 || dt.getDate() !== d) return bad(f, 'dobinvalid', 'r_d');
      var age = now.getFullYear() - y - ((now.getMonth() < m - 1 || (now.getMonth() === m - 1 && now.getDate() < d)) ? 1 : 0);
      if (dt > now || age > 110) return bad(f, 'dobinvalid', 'r_y');
      /* The date of birth is discarded here: only the age group is kept, in memory. */
      reg.d = reg.m = reg.y = ''; d = m = y = dt = null;
      if (age < 14) { reg = newReg(); reg.blocked = true; } else { reg.band = age < 18 ? '14_17' : '18_plus'; reg.step = 2; }
      reg.focus = true; return paint();
    }
    if (reg.step === 2) { if (!reg.band) { reg.step = 1; } else { reg.step = 3; } reg.focus = true; return paint(); }
    if (reg.step === 3) {
      var em = reg.email.trim();
      if (!em) return bad(f, 'missing', 'r_em');
      if (em.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(em)) return bad(f, 'bademail', 'r_em');
      if (!reg.p1) return bad(f, 'missing', 'r_p1');
      if (reg.p1.length < MIN_PW) return bad(f, 'short', 'r_p1');
      if (!reg.p2) return bad(f, 'missing', 'r_p2');
      if (reg.p1 !== reg.p2) return bad(f, 'nomatch', 'r_p2');
      reg.step = 4; reg.focus = true; return paint();
    }
    if (reg.step === 4) {
      if (!reg.terms) return bad(f, 'needconsent', 'r_t');
      if (!reg.privacy) return bad(f, 'needconsent', 'r_pv');
      if (!reg.band || !reg.email || reg.p1.length < MIN_PW || reg.p1 !== reg.p2) { reg.step = reg.band ? 3 : 1; return paint(); }
      keep(); busy(f, true);
      try {
        /* 1. Edge Function verifies a Turnstile token server-side, then issues a single-use eligibility ticket
              (self-declared age group + current legal versions only; it does not prove anyone's age). */
        /* r4: both single-use tokens are obtained in parallel by two widgets (usually already solved in the
              background since step 4 opened). Nothing is sent unless BOTH checks succeeded. */
        var t1, t2; try { var tt = await Promise.all([captcha(f, 'register', 0), captcha(f, 'register', 1)]); t1 = tt[0]; t2 = tt[1]; } catch (ce) { setMsg(f, 'err', capKey(ce)); return; }
        var r1 = await getTicket(t1);
        if (!r1.ticket) { setMsg(f, 'err', r1.err); return; }
        /* 2. Supabase verifies the second token and creates the user; the Before User Created hook checks
              the ticket server-side. */
        var r2 = await sb.auth.signUp({ email: reg.email.trim(), password: reg.p1, options: Object.assign({ emailRedirectTo: location.origin + '/', data: { pe_ticket: r1.ticket } }, capOpt(t2)) });
        r1 = null;
        if (r2.error && !/user_already_exists|email_exists|already registered/i.test((r2.error.code || '') + ' ' + (r2.error.message || ''))) { setMsg(f, 'err', regErr(r2.error)); return; }
        /* Same screen whether or not the email already had an account (no account enumeration). */
        markSignup(); reg.sentTo = reg.email.trim(); reg.p1 = reg.p2 = ''; reg.step = 5; reg.resendAt = Date.now() + 60000; reg.focus = true; paint();
      } catch (x) { setMsg(f, 'err', 'network'); } finally { tsReset(f); busy(f, false); }
      return;
    }
    if (reg.step === 5) { keep(); return doResend(f, reg.sentTo); }
  }
  async function doResend(f, em) {
    if (Date.now() < reg.resendAt) return setMsg(f, 'err', 'wait');
    if (!em) return setMsg(f, 'err', 'missing');
    if (typeof sb.auth.resend !== 'function') return setMsg(f, 'err', 'generic');
    busy(f, true);
    try {
      var tok; try { tok = await captcha(f, 'resend'); } catch (ce) { setMsg(f, 'err', capKey(ce)); return; }
      var r = await sb.auth.resend({ type: 'signup', email: em, options: Object.assign({ emailRedirectTo: location.origin + '/' }, capOpt(tok)) }), k = r.error ? errKey(r.error) : '';
      if (k === 'captcha') { setMsg(f, 'err', k); return; }
      reg.resendAt = Date.now() + 60000; markSignup();
      if (k === 'rate' || k === 'network') setMsg(f, 'err', k); else setMsg(f, 'good', 'resent');
    } catch (x) { setMsg(f, 'err', 'network'); } finally { tsReset(f); busy(f, false); }
  }
  async function doLogout() {
    var b = Q('#lo'); if (b) b.disabled = true;
    try { var r = await sb.auth.signOut(); if (r && r.error) await sb.auth.signOut({ scope: 'local' }); } catch (x) { try { await sb.auth.signOut({ scope: 'local' }); } catch (y) { } }
    session = null; stat = { uid: '', d: null, busy: false }; cmp = newCmp(); mode = 'login'; setFlash('loggedout', 'login'); go('#login');
  }
  async function doAcctReset() {
    var f = Q('#account .card'), em = session && session.user && session.user.email, b = Q('#rp'); if (!em) return;
    if (b) b.disabled = true;
    try {
      var tok; try { tok = await captcha(f, 'reset'); } catch (ce) { setMsg(f, 'err', capKey(ce)); return; }
      markRecovery(); var r = await sb.auth.resetPasswordForEmail(em, Object.assign({ redirectTo: location.origin + '/' }, capOpt(tok))), k = r.error ? errKey(r.error) : '';
      if (k === 'rate' || k === 'captcha') setMsg(f, 'err', k); else setMsg(f, 'good', 'sent');
    } catch (x) { setMsg(f, 'err', 'network'); } finally { tsReset(f); if (b) b.disabled = false; }
  }

  /* ---------- guards, titles, events ---------- */
  var TITLES = { login: ['Log in', 'Connexion'], account: ['Account', 'Mon compte'], reset: ['Choose your password', 'Choisissez votre mot de passe'], confirm: ['Confirm', 'Confirmation'], register: ['Create an account', 'Créer un compte'] };
  function guard() {
    var h = cur();
    if (h === 'account' && ready && !session && reason === 'ok') { setFlash(flash || 'needlogin', 'login'); go('#login'); }
    else if (h === 'login' && ready && session && mode === 'login') go('#account');
    else if (h === 'register' && ready && session) go('#account');
    else if (h === 'reset' && ready && !session && reason === 'ok') go('#login');
    else if (h === 'confirm' && !pending) go('#login');
    else if (TITLES[h]) document.title = T(TITLES[h]) + ' · Project Edge';
  }
  /* r4 (issue 2): registration data lives in memory only. Leaving the registration flow (anything other than
     #register and the Terms / Privacy pages it links to) discards it, including the password and the DOB
     still in the form, so "Create an account" always starts a genuinely new registration at step 1.
     The under-14 block of this page load is kept (unchanged age protection). Back/Continue inside the
     flow and language switches do not change the address, so they keep the current step. */
  var REG_PAGES = ['register', 'terms', 'privacy'];
  function discardReg() {
    /* the form itself first: values typed or selected but not yet submitted must not be read back in */
    var f = Q('#rg'); if (f) { f.setAttribute('data-step', 'done'); try { f.reset(); } catch (e) { } }
    var blocked = reg.blocked; reg = newReg(); reg.blocked = blocked;
  }
  addEventListener('hashchange', function () {
    if (REG_PAGES.indexOf(cur()) < 0) discardReg();
    /* Safety net: if tokens/errors ever arrive via a hash-only navigation (the head script only runs on page load), remove them and discard them. */
    if (/(^#|&)(access_token|refresh_token|error_code|error)=/.test(location.hash)) { history.replaceState(null, '', location.pathname + '#login'); setFlash('linkerr', 'login'); go('#login'); return; }
    if (cur() !== 'login') mode = 'login'; if (cur() === 'register') reg.focus = true; guard(); paint(); if (flash && cur() !== flashPage) flash = '';
  });

  var _ra = render;
  render = function () { _ra(); paint(); };

  /* Consume a Supabase email link (default templates). Tokens only ever live in memory and are verified with the Supabase server. */
  async function consumeLink() {
    var ty = null;
    try {
      var r, u;
      if (linkTokens) {
        var x = linkTokens; linkTokens = null; ty = x.ty;
        r = await sb.auth.setSession({ access_token: x.at, refresh_token: x.rt }); x.at = x.rt = null;
        if (r.error || !r.data || !r.data.session) throw r.error || new Error('no session');
      } else if (linkCode) {
        var c = linkCode; linkCode = null;
        r = await sb.auth.exchangeCodeForSession(c);
        if (r.error || !r.data || !r.data.session) throw r.error || new Error('no session');
        var rec = takeRecovery(), sup = takeSignup();
        ty = (rec || /recovery/i.test(String((r.data && r.data.redirectType) || ''))) ? 'recovery' : (sup ? 'signup' : 'login');
      }
      u = await sb.auth.getUser(); /* asks the Supabase server whether the token is genuine */
      if (u.error || !u.data || !u.data.user) { try { await sb.auth.signOut({ scope: 'local' }); } catch (e2) { } throw u.error || new Error('no user'); }
      session = r.data.session; verifying = false;
      if (ty === 'signup') { reg = newReg(); setFlash('confirmed', 'account'); }
      go(ty === 'invite' || ty === 'recovery' ? '#reset' : '#account');
    } catch (err) {
      verifying = false; session = null;
      setFlash(errKey(err) === 'pkce' ? 'pkce' : 'linkerr', 'login'); go('#login');
    }
  }

  if (reason === 'ok') {
    sb = window.supabase.createClient(String(C.SUPABASE_URL).trim().replace(/\/+$/, ''), String(C.SUPABASE_PUBLISHABLE_KEY).trim(), { auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false, flowType: 'pkce' } });
    var A = sb && sb.auth;
    if (!A || typeof A.setSession !== 'function' || typeof A.exchangeCodeForSession !== 'function' || typeof A.verifyOtp !== 'function' || typeof A.getUser !== 'function') { reason = 'nolib'; sb = null; verifying = false; ready = true; }
    else {
      A.onAuthStateChange(function (ev, s) { session = s || null; setTimeout(function () { if (ev === 'PASSWORD_RECOVERY') go('#reset'); paint(); }, 0); });
      A.getSession().then(async function (r) {
        session = (r && r.data && r.data.session) || null;
        if (linkTokens || linkCode) { await consumeLink(); }
        ready = true; guard(); paint();
      }).catch(function () { verifying = false; ready = true; guard(); paint(); });
    }
  } else { linkTokens = null; linkCode = null; verifying = false; ready = true; }
  if (pending && reason === 'ok') go('#confirm');
  paint(); guard();
})();
