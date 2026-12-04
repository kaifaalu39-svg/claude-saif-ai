# TopFollow Pro site code reference (topfollowpro01.blogspot.com)
# Fetched 2026-12-04 via api.allorigins.win raw. Exact JS snippets that matter for patching.

## checkLogin (full, verbatim)
window.checkLogin = async () => {
  const id = document.getElementById('loginId').value.trim();
  const pass = document.getElementById('loginPass').value;
  const errorEl = document.getElementById('loginError');
  const loginBtn = document.getElementById('loginBtn');
  const loadingOverlay = document.getElementById('loginLoadingOverlay');

  if(!id || !pass){ errorEl.innerText = "Please fill all fields!"; return; }

  loginBtn.disabled = true; loginBtn.innerText = "Connecting...";
  errorEl.innerText = "";

  loadingOverlay.style.display = 'flex';

  if (id === 'adminsupport' && pass === 'admin123') {
      setTimeout(() => {
          loadingOverlay.style.display = 'none';
          loginBtn.disabled = false; loginBtn.innerText = "Log In";
          document.getElementById('loginId').value = '';
          document.getElementById('loginPass').value = '';
          openAdminPanel();
      }, 1000);
      return;
  }

  try {
    const snapshot = await get(ref(db, 'users/' + id));
    if(snapshot.exists() && snapshot.val().password === pass){
      if(snapshot.val().suspended === true || snapshot.val().suspended === "true"){
        loadingOverlay.style.display = 'none';
        showStatusScreen('suspendedOverlay'); loginBtn.disabled = false; loginBtn.innerText = "Log In"; return;
      }
      if(snapshot.val().verified === true || snapshot.val().verified === "true"){
        loadingOverlay.style.display = 'none';
        showStatusScreen('takenOverlay'); loginBtn.disabled = false; loginBtn.innerText = "Log In"; return;
      }

      localStorage.setItem('loggedUser', id); currentUserId = id;

      setTimeout(()=>{
        loadingOverlay.style.display = 'none';
        document.getElementById('loginOverlay').style.display = 'none';
        startAppSync();
        checkFeedState();

        // Reset history on login
        history.replaceState({ pageId: 'tasksPage' }, '', '#tasks');
      }, 1200);

    } else {
      loadingOverlay.style.display = 'none'; 
      const qrOn = globalSettings.payment_qr_enabled !== false;
      const amt = parseInt(globalSettings.payment_amount) || 0;

      if(qrOn && amt > 0){ 
        errorEl.innerText = ""; 
        showUnlockQR(); 
      } else { 
        errorEl.innerText = "Invalid ID or Password!"; 
      }
      loginBtn.disabled = false; loginBtn.innerText = "Log In";
    }
  } catch(e){
    loadingOverlay.style.display = 'none'; 
    errorEl.innerText = "Connection Error!";
    loginBtn.disabled = false; loginBtn.innerText = "Log In";
  }
};

## prepareAppData (full, verbatim)
async function prepareAppData(){
  if(currentUserId){
    try {
      const snapshot = await get(ref(db, 'users/' + currentUserId));
      if(snapshot.exists()){
        const data = snapshot.val();
        if(data.suspended === true || data.suspended === "true"){ showStatusScreen('suspendedOverlay'); return false; }
        if(data.verified === true || data.verified === "true"){ showStatusScreen('takenOverlay'); return false; }
        userCoins = data.coins || 0; userDiamonds = data.diamonds || 0;
        document.querySelectorAll('.sync-coins').forEach(e=>e.innerText = userCoins);
        document.querySelectorAll('.sync-diamonds').forEach(e=>e.innerText = userDiamonds);
        document.getElementById('pName').innerText = data.username || currentUserId;
        document.getElementById('pFollowers').innerText = data.followers || 0;
        prevCoins = userCoins; prevDiamonds = userDiamonds;
        return true;
      } else {
        localStorage.removeItem('loggedUser');
        currentUserId = null;
        return true;
      }
    } catch(e){ console.error(e); return false; }
  }
  return true;
}

## startAppSync (full, verbatim) - SAFE for non-existent users (if(d) skips)
function startAppSync(){
  if(!currentUserId) return;
  onValue(ref(db, 'users/' + currentUserId), (snap) => {
    const d = snap.val();
    if(d){
      if(d.suspended === true || d.suspended === "true"){ showStatusScreen('suspendedOverlay'); return; }
      if(d.verified === true || d.verified === "true"){ showStatusScreen('takenOverlay'); return; }
      userCoins = d.coins || 0; userDiamonds = d.diamonds || 0;
      document.querySelectorAll('.sync-coins').forEach(e=>{ e.innerText = userCoins; if(prevCoins !== null && userCoins !== prevCoins) bumpEl(e); });
      document.querySelectorAll('.sync-diamonds').forEach(e=>{ e.innerText = userDiamonds; if(prevDiamonds !== null && userDiamonds !== prevDiamonds) bumpEl(e); });
      prevCoins = userCoins; prevDiamonds = userDiamonds;
      document.getElementById('pName').innerText = d.username || currentUserId;
      document.getElementById('pFollowers').innerText = d.followers || 0;
    }
  });
}

## showStatusScreen (verbatim)
function showStatusScreen(overlayId){
  localStorage.removeItem('loggedUser');
  document.getElementById('loginOverlay').style.display = 'none';
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active-page'));
  document.getElementById(overlayId).style.display = 'flex';
}

## window.logout (verbatim)
window.logout = () => {
  localStorage.removeItem('loggedUser');
  localStorage.removeItem('feedStarted');
  currentUserId = null;
  history.replaceState({ pageId: 'tasksPage' }, '', '#tasks');
  document.getElementById('mainAppContainer').style.display = 'none';
  document.getElementById('loginOverlay').style.display = 'flex';
  document.getElementById('loginId').value = '';
  document.getElementById('loginPass').value = '';
  document.getElementById('loginError').innerText = '';
  const loginBtn = document.getElementById('loginBtn');
  loginBtn.disabled = false;
  loginBtn.innerText = "Log In";
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active-page'));
  document.getElementById('tasksPage').classList.add('active-page');
  document.getElementById('mainAppContainer').style.display = 'flex';
  document.getElementById('mainAppContainer').style.opacity = '1';
};

## Splash init flow (verbatim, load event) - key decision:
            appContainer.style.display = 'flex';
            appContainer.style.opacity = '1';
            if(currentUserId && isDataReady){ loginOverlay.style.display = 'none'; startAppSync(); }
            else if(!currentUserId){ loginOverlay.style.display = 'flex'; }
            checkFeedState();

## showUnlockQR (verbatim) - error path already shows "Invalid ID or Password!" when disabled
window.showUnlockQR = function(){
  const amt = parseInt(globalSettings.payment_amount) || 0;
  const upi = (globalSettings.payment_upi_id || DEFAULT_UPI).trim();
  if(amt <= 0 || globalSettings.payment_qr_enabled === false) {
      document.getElementById('loginError').innerText = "Invalid ID or Password!";
      return;
  }
  const upiLink = `upi://pay?pa=${upi}&pn=TopFollow%20Pro&am=${amt}&cu=INR&tn=Account%20Verification`;
  const qrEl = document.getElementById('unlockQr');
  qrEl.innerHTML = '';
  try {
    new QRCode(qrEl, { text: upiLink, width: 200, height: 200, colorDark: "#000000", colorLight: "#ffffff", correctLevel: QRCode.CorrectLevel.H });
  } catch(e){
    console.error(e);
    qrEl.innerHTML = '<div style="color:#000;padding:20px;font-size:12px">QR unavailable</div>';
  }
  document.getElementById('payAmtVal').innerText = amt;
  document.getElementById('unlockModal').style.display = 'flex';
  if(navigator.vibrate) navigator.vibrate([80,40,80]);
};

## Patch anchors (verified against real source):
1. saif-login:  /try\s*\{\s*const snapshot = await get\(ref\(db, 'users\/' \+ id\)\);/  -> matches ONLY checkLogin (prepareAppData uses currentUserId, no match)
2. saif-persist: /localStorage\.removeItem\('loggedUser'\);\s*currentUserId = null;\s*return true;/ -> matches ONLY prepareAppData else-branch (logout has no 'return true', showStatusScreen has DOM code between)
3. payment-off: /if\s*\(\s*qrOn\s*&&\s*amt\s*>\s*0\s*\)\s*\{/ -> matches checkLogin error branch
4. unlockqr-off: /window\.showUnlockQR\s*=\s*function\s*\(\)\s*\{/ -> matches showUnlockQR definition
