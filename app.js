import { initializeApp } from "https://www.gstatic.com/firebasejs/13.5.1/firebase-app.js";
import { getAnalytics } from "https://www.gstatic.com/firebasejs/13.5.1/firebase-analytics.js";
import {
  getAuth,
  signInWithEmailAndPassword,
  signOut,
  onAuthStateChanged,
  updatePassword,
} from "https://www.gstatic.com/firebasejs/13.5.1/firebase-auth.js";
import {
  getFirestore,
  collection,
  doc,
  getDoc,
  getDocs,
  setDoc,
  updateDoc,
  deleteDoc,
  onSnapshot,
  query,
  orderBy,
} from "https://www.gstatic.com/firebasejs/13.5.1/firebase-firestore.js";

const firebaseConfig = {
  apiKey: "AIzaSyAvFcVhcJqYdGlrF476gqZmR6XjpL8Un-I",
  authDomain: "sojal-pharmacy.firebaseapp.com",
  projectId: "sojal-pharmacy",
  storageBucket: "sojal-pharmacy.firebasestorage.app",
  messagingSenderId: "292767968771",
  appId: "1:292767968771:web:8a592f13fd2c18cd29a836",
  measurementId: "G-30H0PP1YPJ",
};

const app = initializeApp(firebaseConfig);
try {
  getAnalytics(app);
} catch {
  // Analytics may be blocked in some browsers
}
const db = getFirestore(app);
const auth = getAuth(app);

const DEFAULT_ADMIN_CRED = {
  id: "sojal-owner",
  salt: "sph-owner-salt-2026",
  passHash: "",
  name: "Owner (Sojal Pharmacy)",
};
const DEFAULT_ADMIN_INIT_PASS = "Sojal@2026";
let ADMIN_CRED = structuredClone(DEFAULT_ADMIN_CRED);

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 30 * 1000;
const ADMIN_SESSION_TTL = 2 * 60 * 60 * 1000;
const CUSTOMER_SESSION_TTL = 24 * 60 * 60 * 1000;
const MAX_UPLOAD_BYTES = 700 * 1024; // Kept under Firestore 1 MB document limit

let failedLoginAttempts = 0;
let lockoutUntil = 0;

const DEFAULT_STORE_INFO = {
  dlNumber: "DL-UP-20B/2025/004812 & 21B/2025/004813",
  dlValid: "31 Dec 2030",
  dlPhoto: "",
  address: "Shop No. 12, Ground Floor, Main Market Road, Near City Hospital, Lucknow, Uttar Pradesh - 226001",
  pharmName: "Mr. Sojal Verma",
  pharmReg: "UPPC-104829",
  pharmQual: "B.Pharm (Registered Pharmacist)",
  pharmPhoto: "",
  phone: "+91 98765 43210",
  timing: "Mon–Sun: 8:00 AM – 10:00 PM",
};

const DEFAULT_MEDICINES = [
  { id: "m1", name: "Paracetamol 650mg", category: "Tablet", batch: "SP2601", expiry: "09/2028", price: 32, gst: 12, qty: 120 },
  { id: "m2", name: "Azithromycin 500mg", category: "Tablet", batch: "AZ2511", expiry: "06/2027", price: 118, gst: 12, qty: 45 },
  { id: "m3", name: "Pantoprazole 40mg + Domperidone", category: "Capsule", batch: "PD2602", expiry: "11/2027", price: 96, gst: 12, qty: 64 },
  { id: "m4", name: "Cetirizine 10mg", category: "Tablet", batch: "CT2508", expiry: "04/2028", price: 24, gst: 12, qty: 90 },
  { id: "m5", name: "Vitamin D3 60000 IU", category: "Supplement", batch: "VD2603", expiry: "12/2027", price: 145, gst: 12, qty: 28 },
  { id: "m6", name: "Benadryl Cough Syrup 100ml", category: "Syrup", batch: "BC2512", expiry: "08/2027", price: 135, gst: 12, qty: 18 },
  { id: "m7", name: "Metformin 500mg SR", category: "Tablet", batch: "MF2601", expiry: "10/2028", price: 48, gst: 12, qty: 75 },
  { id: "m8", name: "Betadine Ointment 20g", category: "Ointment", batch: "BT2509", expiry: "05/2027", price: 112, gst: 12, qty: 9 },
  { id: "m9", name: "Digital Thermometer", category: "Healthcare", batch: "DT2604", expiry: "N/A", price: 220, gst: 18, qty: 14 },
];

let storeInfo = structuredClone(DEFAULT_STORE_INFO);
let medicines = [];
let bills = [];
let users = [];
let orders = [];
let session = loadSession(); // Persists across page refresh via sessionStorage (no localStorage)

function loadSession() {
  try {
    const raw = sessionStorage.getItem("sph_session");
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function saveSession(next) {
  session = next;
  try {
    if (next) sessionStorage.setItem("sph_session", JSON.stringify(next));
    else sessionStorage.removeItem("sph_session");
  } catch {
    // ignore storage errors
  }
}
let cart = []; // Admin POS cart
let orderCart = []; // Customer online order cart

/* Crypto Helpers */
async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hashPassword(password, salt) {
  return sha256Hex(`${salt}:${password}`);
}

function generateSalt() {
  const buf = new Uint8Array(12);
  crypto.getRandomValues(buf);
  return Array.from(buf)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function isSafeImageDataUrl(url) {
  return typeof url === "string" && /^data:image\/(png|jpe?g|webp|gif);base64,/i.test(url);
}

function showToast(msg) {
  const toast = document.getElementById("toast");
  toast.textContent = msg;
  toast.classList.add("show");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => toast.classList.remove("show"), 2600);
}

function formatMoney(n) {
  return `₹${Number(n || 0).toFixed(2)}`;
}

function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, (ch) => {
    const map = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
    return map[ch];
  });
}

function isAdmin() {
  if (!session || session.role !== "admin") return false;
  if (session.createdAt && Date.now() - session.createdAt > ADMIN_SESSION_TTL) {
    session = null;
    return false;
  }
  return true;
}

function isCustomer() {
  if (!session || session.role !== "customer") return false;
  if (session.createdAt && Date.now() - session.createdAt > CUSTOMER_SESSION_TTL) {
    session = null;
    return false;
  }
  return true;
}

function applyRoleMode() {
  document.body.classList.remove("mode-public", "mode-customer", "mode-admin");
  if (isAdmin()) {
    document.body.classList.add("mode-admin");
  } else if (isCustomer()) {
    document.body.classList.add("mode-customer");
  } else {
    document.body.classList.add("mode-public");
  }

  const openAuthBtn = document.getElementById("openAuthBtn");
  const logoutBtn = document.getElementById("logoutBtn");
  if (session) {
    openAuthBtn.hidden = true;
    logoutBtn.hidden = false;
    logoutBtn.textContent = `Logout (${session.name.split(" ")[0]})`;
  } else {
    openAuthBtn.hidden = false;
    logoutBtn.hidden = true;
  }

  renderStock();
  renderMyOrders();
  renderAdminOrders();
  renderHistory();
}

/* Firestore Bootstrap & Real-Time Listeners */
async function initFirestore() {
  try {
    // 1. Seed storeConfig/info if empty
    const infoRef = doc(db, "storeConfig", "info");
    const infoSnap = await getDoc(infoRef);
    if (!infoSnap.exists()) {
      await setDoc(infoRef, DEFAULT_STORE_INFO);
    }

    // 2. Seed storeConfig/admin if empty
    const adminRef = doc(db, "storeConfig", "admin");
    const adminSnap = await getDoc(adminRef);
    if (!adminSnap.exists()) {
      const salt = DEFAULT_ADMIN_CRED.salt;
      const passHash = await hashPassword(DEFAULT_ADMIN_INIT_PASS, salt);
      ADMIN_CRED = { id: DEFAULT_ADMIN_CRED.id, salt, passHash, name: DEFAULT_ADMIN_CRED.name };
      await setDoc(adminRef, ADMIN_CRED);
    } else {
      ADMIN_CRED = adminSnap.data();
    }

    // 3. Seed default medicines if collection is empty
    const medsSnap = await getDocs(collection(db, "medicines"));
    if (medsSnap.empty) {
      await Promise.all(
        DEFAULT_MEDICINES.map((m) => setDoc(doc(db, "medicines", m.id), { ...m, createdAt: Date.now() }))
      );
    }
  } catch (err) {
    console.error("Firestore init error:", err);
    showToast("Could not connect to database. Check Firestore rules.");
  }

  // Listen for Firebase Auth state (Admin Login / Logout — persists across refresh)
  onAuthStateChanged(auth, (fbUser) => {
    if (fbUser) {
      saveSession({
        role: "admin",
        id: fbUser.uid,
        name: fbUser.email || "Owner (Sojal Pharmacy)",
        createdAt: Date.now(),
      });
      applyRoleMode();
    } else if (session?.role === "admin") {
      saveSession(null);
      applyRoleMode();
    }
  });

  // Real-time listeners
  onSnapshot(doc(db, "storeConfig", "info"), (snap) => {
    if (snap.exists()) {
      storeInfo = { ...DEFAULT_STORE_INFO, ...snap.data() };
      renderStoreInfo();
    }
  });

  onSnapshot(doc(db, "storeConfig", "admin"), (snap) => {
    if (snap.exists()) {
      ADMIN_CRED = snap.data();
    }
  });

  onSnapshot(query(collection(db, "medicines"), orderBy("createdAt", "desc")), (snap) => {
    medicines = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
    renderStock();
  });

  onSnapshot(query(collection(db, "bills"), orderBy("createdAt", "desc")), (snap) => {
    bills = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
    renderHistory();
  });

  onSnapshot(query(collection(db, "orders"), orderBy("createdAt", "desc")), (snap) => {
    orders = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
    renderMyOrders();
    renderAdminOrders();
    renderStock();
  });

  onSnapshot(collection(db, "users"), (snap) => {
    users = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
  });
}

/* Render Store Compliance Info + Photos */
function renderStoreInfo() {
  document.getElementById("displayDlNumber").textContent = storeInfo.dlNumber;
  document.getElementById("displayDlValid").textContent = storeInfo.dlValid;
  document.getElementById("displayAddress").textContent = storeInfo.address;
  document.getElementById("displayPharmName").textContent = storeInfo.pharmName;
  document.getElementById("displayPharmReg").textContent = storeInfo.pharmReg;
  document.getElementById("displayPharmQual").textContent = storeInfo.pharmQual;
  document.getElementById("displayPhone").textContent = storeInfo.phone;
  document.getElementById("displayTiming").textContent = storeInfo.timing;
  document.getElementById("footerAddress").textContent = storeInfo.address;
  document.getElementById("footerDl").textContent = storeInfo.dlNumber;

  const dlImg = document.getElementById("displayDlPhoto");
  const dlPh = document.getElementById("displayDlPlaceholder");
  if (isSafeImageDataUrl(storeInfo.dlPhoto)) {
    dlImg.src = storeInfo.dlPhoto;
    dlImg.hidden = false;
    dlPh.hidden = true;
  } else {
    dlImg.hidden = true;
    dlPh.hidden = false;
  }

  const pImg = document.getElementById("displayPharmPhoto");
  const pPh = document.getElementById("displayPharmPlaceholder");
  if (isSafeImageDataUrl(storeInfo.pharmPhoto)) {
    pImg.src = storeInfo.pharmPhoto;
    pImg.hidden = false;
    pPh.hidden = true;
  } else {
    pImg.hidden = true;
    pPh.hidden = false;
  }
}

/* Render Medicines Table */
function renderStock() {
  const queryText = document.getElementById("stockSearch").value.trim().toLowerCase();
  const cat = document.getElementById("stockCategoryFilter").value;
  const adminView = isAdmin();

  const filtered = medicines.filter((m) => {
    const matchCat = cat === "ALL" || m.category === cat;
    const matchText =
      !queryText ||
      String(m.name || "").toLowerCase().includes(queryText) ||
      String(m.category || "").toLowerCase().includes(queryText) ||
      (adminView && String(m.batch || "").toLowerCase().includes(queryText));
    return matchCat && matchText;
  });

  const isSearching = Boolean(queryText) || cat !== "ALL";
  const visibleMeds = isSearching ? filtered : filtered.slice(0, 15);
  const hiddenCount = filtered.length - visibleMeds.length;

  const tbody = document.getElementById("stockTableBody");
  if (visibleMeds.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No matching medicines found.</td></tr>`;
  } else {
    const rowsHtml = visibleMeds
      .map((m) => {
        const pillClass = m.qty === 0 ? "qty-pill out" : m.qty <= 10 ? "qty-pill low" : "qty-pill";
        const pillText = m.qty === 0 ? "Out of Stock" : `${m.qty} units`;
        const actions = adminView
          ? `
            <button type="button" class="btn btn-outline btn-sm" onclick="addMedicineToCart('${escapeHtml(m.id)}', 1)" ${m.qty === 0 ? "disabled" : ""}>+ Bill</button>
            <button type="button" class="btn btn-danger-ghost" onclick="removeMedicine('${escapeHtml(m.id)}')">Remove</button>
          `
          : `
            <button type="button" class="btn btn-primary btn-sm" onclick="addToOrderCart('${escapeHtml(m.id)}')" ${m.qty === 0 ? "disabled" : ""}>
              ${m.qty === 0 ? "Out of Stock" : "Add to Order"}
            </button>
          `;

        return `
          <tr>
            <td><strong>${escapeHtml(m.name)}</strong></td>
            <td>${escapeHtml(m.category)}</td>
            <td class="admin-only">${escapeHtml(m.batch)} <span style="color:#64748b">/ ${escapeHtml(m.expiry)}</span></td>
            <td><strong>${formatMoney(m.price)}</strong></td>
            <td class="admin-only">${m.gst}%</td>
            <td class="admin-only"><span class="${pillClass}">${pillText}</span></td>
            <td class="text-right"><div class="row-actions">${actions}</div></td>
          </tr>
        `;
      })
      .join("");
    const hintRow =
      hiddenCount > 0
        ? `<tr><td colspan="7" class="empty-cell">Showing 15 of ${filtered.length} medicines. Search above to find more.</td></tr>`
        : "";
    tbody.innerHTML = rowsHtml + hintRow;
  }

  document.getElementById("statTotalMeds").textContent = medicines.length;
  document.getElementById("statTotalQty").textContent = medicines.reduce((s, m) => s + Number(m.qty || 0), 0);
  document.getElementById("statPendingOrders").textContent = orders.filter((o) => o.status === "Pending").length;

  const select = document.getElementById("billMedSelect");
  const available = medicines.filter((m) => m.qty > 0);
  select.innerHTML = available.length
    ? available.map((m) => `<option value="${escapeHtml(m.id)}">${escapeHtml(m.name)} — ${formatMoney(m.price)} (Stock: ${m.qty})</option>`).join("")
    : `<option value="">No stock available</option>`;
}

/* Customer Order Cart */
window.addToOrderCart = function (id) {
  const med = medicines.find((m) => m.id === id);
  if (!med || med.qty <= 0) return;
  const existing = orderCart.find((i) => i.id === id);
  if (existing) existing.qty += 1;
  else orderCart.push({ id: med.id, name: med.name, price: med.price, qty: 1 });
  updateOrderCartCount();
  showToast(`${med.name} added to your order cart.`);
};

window.updateOrderCartQty = function (id, delta) {
  const item = orderCart.find((i) => i.id === id);
  if (!item) return;
  item.qty += delta;
  if (item.qty <= 0) orderCart = orderCart.filter((i) => i.id !== id);
  updateOrderCartCount();
  renderOrderCartModal();
};

function updateOrderCartCount() {
  document.getElementById("customerCartCount").textContent = orderCart.reduce((s, i) => s + i.qty, 0);
}

function renderOrderCartModal() {
  const container = document.getElementById("orderCartContent");
  if (orderCart.length === 0) {
    container.innerHTML = `<p class="empty-cell">Your order cart is empty. Browse medicines and click "Add to Order".</p>`;
    return;
  }
  const total = orderCart.reduce((s, i) => s + i.price * i.qty, 0);
  container.innerHTML = `
    <div class="table-wrap">
      <table class="data-table">
        <thead><tr><th>Medicine</th><th>Price</th><th>Qty</th><th class="text-right">Total</th></tr></thead>
        <tbody>
          ${orderCart
            .map(
              (item) => `
              <tr>
                <td><strong>${escapeHtml(item.name)}</strong></td>
                <td>${formatMoney(item.price)}</td>
                <td>
                  <div class="qty-stepper">
                    <button type="button" onclick="updateOrderCartQty('${escapeHtml(item.id)}', -1)">-</button>
                    <span>${item.qty}</span>
                    <button type="button" onclick="updateOrderCartQty('${escapeHtml(item.id)}', 1)">+</button>
                  </div>
                </td>
                <td class="text-right">${formatMoney(item.price * item.qty)}</td>
              </tr>
            `
            )
            .join("")}
        </tbody>
      </table>
    </div>
    <div class="inv-totals" style="margin-top:14px;">
      <div class="summary-line grand-total"><span>Order Total</span><strong>${formatMoney(total)}</strong></div>
    </div>
  `;
}

async function placeCustomerOrder() {
  if (orderCart.length === 0) return showToast("Your cart is empty.");
  if (!isCustomer()) {
    closeModal("orderCartModal");
    openAuthModal("signupTab");
    return showToast("Please create a Customer ID or Login to place your order.");
  }

  const total = orderCart.reduce((s, i) => s + i.price * i.qty, 0);
  const orderId = `ORD-${String(orders.length + 1).padStart(4, "0")}`;
  const order = {
    orderId,
    date: new Date().toLocaleString("en-IN"),
    createdAt: Date.now(),
    customerId: session.id,
    customerName: session.name,
    phone: session.phone,
    address: session.address,
    items: structuredClone(orderCart),
    total,
    status: "Pending",
  };
  await setDoc(doc(db, "orders", orderId), order);
  orderCart = [];
  updateOrderCartCount();
  closeModal("orderCartModal");
  showToast(`Order ${orderId} placed successfully!`);
}

function renderMyOrders() {
  const tbody = document.getElementById("myOrdersBody");
  if (!isCustomer()) return;
  const mine = orders.filter((o) => o.customerId === session.id);
  if (mine.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No orders placed yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = mine
    .map(
      (o) => `
      <tr>
        <td><strong>${escapeHtml(o.orderId)}</strong></td>
        <td>${escapeHtml(o.date)}</td>
        <td>${o.items.map((i) => `${escapeHtml(i.name)} (x${i.qty})`).join(", ")}</td>
        <td><strong>${formatMoney(o.total)}</strong></td>
        <td><span class="qty-pill ${o.status === "Pending" ? "low" : ""}">${escapeHtml(o.status)}</span></td>
      </tr>
    `
    )
    .join("");
}

window.updateOrderStatus = async function (orderId, newStatus) {
  if (!isAdmin()) return;
  if (!["Pending", "Confirmed", "Delivered"].includes(newStatus)) return;
  await updateDoc(doc(db, "orders", orderId), { status: newStatus });
  showToast(`Order ${orderId} marked ${newStatus}`);
};

function renderAdminOrders() {
  const tbody = document.getElementById("adminOrdersBody");
  if (orders.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No customer orders yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = orders
    .map(
      (o) => `
      <tr>
        <td><strong>${escapeHtml(o.orderId)}</strong><br/><span style="font-size:0.78rem;color:#64748b">${escapeHtml(o.date)}</span></td>
        <td>${escapeHtml(o.customerName)}</td>
        <td>${escapeHtml(o.phone)}<br/><span style="font-size:0.78rem;color:#64748b">${escapeHtml(o.address)}</span></td>
        <td>${o.items.map((i) => `${escapeHtml(i.name)} (x${i.qty})`).join(", ")}</td>
        <td><strong>${formatMoney(o.total)}</strong></td>
        <td>
          <select class="status-select" onchange="updateOrderStatus('${escapeHtml(o.orderId)}', this.value)">
            <option value="Pending" ${o.status === "Pending" ? "selected" : ""}>Pending</option>
            <option value="Confirmed" ${o.status === "Confirmed" ? "selected" : ""}>Confirmed</option>
            <option value="Delivered" ${o.status === "Delivered" ? "selected" : ""}>Delivered</option>
          </select>
        </td>
      </tr>
    `
    )
    .join("");
}

/* Remove Medicine (Admin) */
window.removeMedicine = async function (id) {
  if (!isAdmin()) return;
  const med = medicines.find((m) => m.id === id);
  if (!med) return;
  if (!confirm(`Remove "${med.name}" from stock?`)) return;
  await deleteDoc(doc(db, "medicines", id));
  cart = cart.filter((c) => c.id !== id);
  renderCart();
  showToast(`Removed ${med.name}`);
};

/* Admin POS Cart */
window.addMedicineToCart = function (id, qtyToAdd) {
  const med = medicines.find((m) => m.id === id);
  if (!med || med.qty <= 0) return showToast("Medicine is out of stock.");
  const existing = cart.find((c) => c.id === id);
  const newQty = (existing ? existing.qty : 0) + qtyToAdd;
  if (newQty > med.qty) return showToast(`Only ${med.qty} units available in stock.`);
  if (existing) existing.qty = newQty;
  else cart.push({ id: med.id, name: med.name, price: med.price, gst: med.gst, qty: qtyToAdd });
  renderCart();
  showToast(`Added ${med.name} to bill`);
};

window.updateCartQty = function (id, delta) {
  const item = cart.find((c) => c.id === id);
  const med = medicines.find((m) => m.id === id);
  if (!item || !med) return;
  const next = item.qty + delta;
  if (next <= 0) cart = cart.filter((c) => c.id !== id);
  else if (next > med.qty) return showToast(`Max stock reached (${med.qty}).`);
  else item.qty = next;
  renderCart();
};

function calculateTotals() {
  const discountPct = Math.max(0, Math.min(50, Number(document.getElementById("billDiscount").value) || 0));
  const subtotal = cart.reduce((s, item) => s + item.price * item.qty, 0);
  const discount = (subtotal * discountPct) / 100;
  const total = subtotal - discount;
  const gst = cart.reduce((s, item) => {
    const line = item.price * item.qty * (1 - discountPct / 100);
    return s + (line - line / (1 + item.gst / 100));
  }, 0);
  return { subtotal, discountPct, discount, gst, total };
}

function renderCart() {
  const tbody = document.getElementById("billCartBody");
  if (cart.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No items added to bill yet.</td></tr>`;
  } else {
    tbody.innerHTML = cart
      .map(
        (item) => `
        <tr>
          <td><strong>${escapeHtml(item.name)}</strong></td>
          <td>${formatMoney(item.price)}</td>
          <td>
            <div class="qty-stepper">
              <button type="button" onclick="updateCartQty('${escapeHtml(item.id)}', -1)">-</button>
              <span>${item.qty}</span>
              <button type="button" onclick="updateCartQty('${escapeHtml(item.id)}', 1)">+</button>
            </div>
          </td>
          <td>${item.gst}%</td>
          <td>${formatMoney(item.price * item.qty)}</td>
          <td class="text-right"><button type="button" class="btn btn-danger-ghost" onclick="updateCartQty('${escapeHtml(item.id)}', -${item.qty})">&times;</button></td>
        </tr>
      `
      )
      .join("");
  }
  const { subtotal, discount, gst, total } = calculateTotals();
  document.getElementById("sumSubtotal").textContent = formatMoney(subtotal);
  document.getElementById("sumDiscount").textContent = `-${formatMoney(discount)}`;
  document.getElementById("sumGst").textContent = formatMoney(gst);
  document.getElementById("sumTotal").textContent = formatMoney(total);
}

async function generateBill() {
  if (!isAdmin()) return;
  if (cart.length === 0) return showToast("Add at least one medicine to generate a bill.");
  const customerName = document.getElementById("custName").value.trim() || "Walk-in Customer";
  const customerPhone = document.getElementById("custPhone").value.trim() || "-";
  const doctorName = document.getElementById("doctorName").value.trim() || "-";
  const paymentMode = document.getElementById("paymentMode").value;
  const totals = calculateTotals();

  await Promise.all(
    cart.map(async (item) => {
      const med = medicines.find((m) => m.id === item.id);
      if (med) {
        await updateDoc(doc(db, "medicines", med.id), { qty: Math.max(0, med.qty - item.qty) });
      }
    })
  );

  const invoiceNo = `SPH-${new Date().getFullYear()}-${String(bills.length + 1).padStart(4, "0")}`;
  const bill = {
    invoiceNo,
    date: new Date().toLocaleString("en-IN"),
    createdAt: Date.now(),
    customerName,
    customerPhone,
    doctorName,
    paymentMode,
    items: structuredClone(cart),
    ...totals,
  };
  await setDoc(doc(db, "bills", invoiceNo), bill);

  cart = [];
  document.getElementById("custName").value = "";
  document.getElementById("custPhone").value = "";
  document.getElementById("doctorName").value = "";
  document.getElementById("billDiscount").value = "0";
  renderCart();
  openInvoice(bill);
  showToast(`Bill ${invoiceNo} generated!`);
}

function openInvoice(bill) {
  const rows = bill.items
    .map(
      (item, idx) => `
      <tr>
        <td>${idx + 1}</td>
        <td>${escapeHtml(item.name)}</td>
        <td>${item.qty}</td>
        <td>${formatMoney(item.price)}</td>
        <td>${item.gst}%</td>
        <td class="text-right">${formatMoney(item.price * item.qty)}</td>
      </tr>
    `
    )
    .join("");
  document.getElementById("invoicePrintArea").innerHTML = `
    <div class="inv-head">
      <div>
        <div class="inv-brand">Sojal Pharmacy &amp; HealthCare</div>
        <p class="inv-meta">${escapeHtml(storeInfo.address)}</p>
        <p class="inv-meta">Phone: ${escapeHtml(storeInfo.phone)}</p>
      </div>
      <div style="text-align:right">
        <p class="inv-meta"><strong>TAX INVOICE</strong></p>
        <p class="inv-meta">Invoice No.: <strong>${escapeHtml(bill.invoiceNo)}</strong></p>
        <p class="inv-meta">Date: ${escapeHtml(bill.date)}</p>
        <p class="inv-meta">DL No.: ${escapeHtml(storeInfo.dlNumber)}</p>
      </div>
    </div>
    <div class="inv-customer">
      <div><div><strong>Customer:</strong> ${escapeHtml(bill.customerName)}</div><div><strong>Mobile:</strong> ${escapeHtml(bill.customerPhone)}</div></div>
      <div style="text-align:right"><div><strong>Doctor:</strong> ${escapeHtml(bill.doctorName)}</div><div><strong>Payment:</strong> ${escapeHtml(bill.paymentMode)}</div></div>
    </div>
    <table class="data-table">
      <thead><tr><th>#</th><th>Medicine</th><th>Qty</th><th>MRP</th><th>GST</th><th class="text-right">Amount</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
    <div class="inv-totals">
      <div class="summary-line"><span>Subtotal</span><strong>${formatMoney(bill.subtotal)}</strong></div>
      <div class="summary-line"><span>Discount (${bill.discountPct}%)</span><strong>-${formatMoney(bill.discount)}</strong></div>
      <div class="summary-line"><span>Incl. GST</span><strong>${formatMoney(bill.gst)}</strong></div>
      <div class="summary-line grand-total"><span>Grand Total</span><strong>${formatMoney(bill.total)}</strong></div>
    </div>
    <div class="inv-sign">
      <div>Get well soon! Thanks for visiting Sojal Pharmacy &amp; HealthCare.</div>
      <div><strong>Registered Pharmacist:</strong> ${escapeHtml(storeInfo.pharmName)} (${escapeHtml(storeInfo.pharmReg)})</div>
    </div>
  `;
  openModal("invoiceModal");
}

window.viewBillByNo = function (invoiceNo) {
  if (!isAdmin()) return;
  const bill = bills.find((b) => b.invoiceNo === invoiceNo);
  if (bill) openInvoice(bill);
};

function renderHistory() {
  const tbody = document.getElementById("historyTableBody");
  if (bills.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No bills generated yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = bills
    .map(
      (b) => `
      <tr>
        <td><strong>${escapeHtml(b.invoiceNo)}</strong></td>
        <td>${escapeHtml(b.date)}</td>
        <td>${escapeHtml(b.customerName)}</td>
        <td>${b.items.reduce((s, i) => s + i.qty, 0)} units</td>
        <td>${escapeHtml(b.paymentMode)}</td>
        <td><strong>${formatMoney(b.total)}</strong></td>
        <td class="text-right"><button type="button" class="btn btn-outline btn-sm" onclick="viewBillByNo('${escapeHtml(b.invoiceNo)}')">View / Print</button></td>
      </tr>
    `
    )
    .join("");
}

/* File -> Data URL helper (type + size validated for Firestore 1 MB limit) */
function readFileAsDataURL(file) {
  return new Promise((resolve) => {
    if (!file) return resolve("");
    if (!file.type.startsWith("image/") || file.size > MAX_UPLOAD_BYTES) {
      showToast("Please upload a valid image under 700 KB.");
      return resolve("");
    }
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result || "");
      resolve(isSafeImageDataUrl(result) ? result : "");
    };
    reader.onerror = () => resolve("");
    reader.readAsDataURL(file);
  });
}

/* Modal & Tab Helpers */
function openModal(id) {
  document.getElementById(id).hidden = false;
}
function closeModal(id) {
  document.getElementById(id).hidden = true;
}
function openAuthModal(tabName = "loginTab") {
  document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  document.querySelectorAll(".tab-panel").forEach((p) => (p.hidden = p.dataset.panel !== tabName));
  openModal("authModal");
}

document.querySelectorAll("[data-close]").forEach((btn) => {
  btn.addEventListener("click", () => closeModal(btn.dataset.close));
});
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => openAuthModal(btn.dataset.tab));
});

/* Event Listeners */
document.getElementById("stockSearch").addEventListener("input", renderStock);
document.getElementById("stockCategoryFilter").addEventListener("change", renderStock);
document.getElementById("billDiscount").addEventListener("input", renderCart);

document.getElementById("openAuthBtn").addEventListener("click", () => openAuthModal("loginTab"));
document.addEventListener("keydown", (e) => {
  if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === "a") {
    e.preventDefault();
    openAuthModal("loginTab");
  }
});

document.getElementById("openOrderCartBtn").addEventListener("click", () => {
  renderOrderCartModal();
  openModal("orderCartModal");
});
document.getElementById("placeOrderBtn").addEventListener("click", placeCustomerOrder);

document.getElementById("logoutBtn").addEventListener("click", async () => {
  if (auth.currentUser) {
    await signOut(auth);
  }
  saveSession(null);
  applyRoleMode();
  showToast("Logged out successfully.");
});
document.getElementById("switchToPublicBtn").addEventListener("click", async () => {
  if (auth.currentUser) {
    await signOut(auth);
  }
  saveSession(null);
  applyRoleMode();
  showToast("Switched back to Public View.");
});

document.getElementById("openChangePassBtn").addEventListener("click", () => openModal("changePassModal"));

document.getElementById("changePassForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!isAdmin() || !auth.currentUser) return showToast("Please login as Admin first.");
  const newPass = document.getElementById("cpNewPass").value;
  const confirmPass = document.getElementById("cpConfirmPass").value;

  if (newPass !== confirmPass) return showToast("New passwords do not match.");
  if (newPass.length < 6) return showToast("Password must be at least 6 characters.");

  try {
    await updatePassword(auth.currentUser, newPass);
    e.target.reset();
    closeModal("changePassModal");
    showToast("Admin password updated in Firebase Auth!");
  } catch (err) {
    console.error("Password update error:", err);
    showToast("Please logout, login again, and retry password change.");
  }
});

document.getElementById("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (Date.now() < lockoutUntil) {
    const secs = Math.ceil((lockoutUntil - Date.now()) / 1000);
    return showToast(`Too many attempts. Try again in ${secs}s.`);
  }

  const id = document.getElementById("loginId").value.trim();
  const pass = document.getElementById("loginPass").value;

  // Admin Login via Firebase Authentication (Email / Password)
  if (id.includes("@")) {
    try {
      await signInWithEmailAndPassword(auth, id, pass);
      failedLoginAttempts = 0;
      lockoutUntil = 0;
      e.target.reset();
      closeModal("authModal");
      showToast("Owner Admin Mode enabled!");
      return;
    } catch {
      // Fall through to customer check or error message
    }
  }

  const user = users.find((u) => String(u.phone || "").toLowerCase() === id.toLowerCase());
  let userOk = false;
  if (user && user.passHash && user.salt) {
    userOk = (await hashPassword(pass, user.salt)) === user.passHash;
  }

  if (!user || !userOk) {
    failedLoginAttempts += 1;
    if (failedLoginAttempts >= MAX_FAILED_ATTEMPTS) {
      lockoutUntil = Date.now() + LOCKOUT_MS;
      failedLoginAttempts = 0;
      showToast("Too many attempts. Try again in 30s.");
    } else {
      showToast("Invalid ID or password.");
    }
    return;
  }

  failedLoginAttempts = 0;
  lockoutUntil = 0;
  saveSession({ role: "customer", id: user.id, name: user.name, phone: user.phone, address: user.address, createdAt: Date.now() });
  e.target.reset();
  closeModal("authModal");
  applyRoleMode();
  showToast(`Welcome back, ${user.name}!`);
});

document.getElementById("signupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const name = document.getElementById("suName").value.trim();
  const phone = document.getElementById("suPhone").value.trim();
  const address = document.getElementById("suAddress").value.trim();
  const pass = document.getElementById("suPass").value;
  if (users.some((u) => String(u.phone || "").toLowerCase() === phone.toLowerCase())) {
    return showToast("Account with this mobile/email already exists. Please login.");
  }
  const salt = generateSalt();
  const passHash = await hashPassword(pass, salt);
  const userId = `u${Date.now()}`;
  const user = { id: userId, name, phone, address, salt, passHash, createdAt: Date.now() };
  await setDoc(doc(db, "users", userId), user);
  saveSession({ role: "customer", id: userId, name, phone, address, createdAt: Date.now() });
  e.target.reset();
  closeModal("authModal");
  applyRoleMode();
  showToast("Customer ID created! You can now place orders.");
});

document.getElementById("openAddMedBtn").addEventListener("click", () => openModal("addMedModal"));
document.getElementById("addMedForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!isAdmin()) return;
  const id = `m${Date.now()}`;
  const med = {
    id,
    name: document.getElementById("medName").value.trim(),
    category: document.getElementById("medCategory").value,
    batch: document.getElementById("medBatch").value.trim(),
    expiry: document.getElementById("medExpiry").value.trim(),
    price: Number(document.getElementById("medPrice").value),
    qty: Number(document.getElementById("medQty").value),
    gst: Number(document.getElementById("medGst").value),
    createdAt: Date.now(),
  };
  await setDoc(doc(db, "medicines", id), med);
  e.target.reset();
  closeModal("addMedModal");
  showToast(`${med.name} added to stock.`);
});

document.getElementById("editStoreInfoBtn").addEventListener("click", () => {
  if (!isAdmin()) return;
  document.getElementById("inputDlNumber").value = storeInfo.dlNumber;
  document.getElementById("inputDlValid").value = storeInfo.dlValid;
  document.getElementById("inputAddress").value = storeInfo.address;
  document.getElementById("inputPharmName").value = storeInfo.pharmName;
  document.getElementById("inputPharmReg").value = storeInfo.pharmReg;
  document.getElementById("inputPharmQual").value = storeInfo.pharmQual;
  document.getElementById("inputPhone").value = storeInfo.phone;
  document.getElementById("inputTiming").value = storeInfo.timing;
  openModal("storeInfoModal");
});

document.getElementById("storeInfoForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!isAdmin()) return;
  const dlFile = document.getElementById("inputDlPhoto").files?.[0];
  const pharmFile = document.getElementById("inputPharmPhoto").files?.[0];
  const dlPhoto = dlFile ? await readFileAsDataURL(dlFile) : storeInfo.dlPhoto;
  const pharmPhoto = pharmFile ? await readFileAsDataURL(pharmFile) : storeInfo.pharmPhoto;

  storeInfo = {
    dlNumber: document.getElementById("inputDlNumber").value.trim(),
    dlValid: document.getElementById("inputDlValid").value.trim(),
    dlPhoto,
    address: document.getElementById("inputAddress").value.trim(),
    pharmName: document.getElementById("inputPharmName").value.trim(),
    pharmReg: document.getElementById("inputPharmReg").value.trim(),
    pharmQual: document.getElementById("inputPharmQual").value.trim(),
    pharmPhoto,
    phone: document.getElementById("inputPhone").value.trim(),
    timing: document.getElementById("inputTiming").value.trim(),
  };
  await setDoc(doc(db, "storeConfig", "info"), storeInfo);
  closeModal("storeInfoModal");
  showToast("Licence, pharmacist details & photos updated.");
});

document.getElementById("addToBillBtn").addEventListener("click", () => {
  const id = document.getElementById("billMedSelect").value;
  const qty = Math.max(1, Number(document.getElementById("billMedQty").value) || 1);
  if (!id) return;
  addMedicineToCart(id, qty);
  document.getElementById("billMedQty").value = "1";
});

document.getElementById("clearBillBtn").addEventListener("click", () => {
  if (cart.length === 0) return;
  cart = [];
  renderCart();
  showToast("Current bill cleared.");
});

document.getElementById("generateBillBtn").addEventListener("click", generateBill);

/* Initial Render & Connect to Firestore */
renderStoreInfo();
applyRoleMode();
renderCart();
updateOrderCartCount();
initFirestore();

/* Drug Licence Photo Full-Page Lightbox */
const dlPhotoEl = document.getElementById("displayDlPhoto");
const photoLightbox = document.getElementById("photoLightbox");
const lightboxImg = document.getElementById("lightboxImg");

if (dlPhotoEl && photoLightbox && lightboxImg) {
  dlPhotoEl.addEventListener("click", () => {
    if (!dlPhotoEl.hidden && isSafeImageDataUrl(dlPhotoEl.src)) {
      lightboxImg.src = dlPhotoEl.src;
      photoLightbox.hidden = false;
    }
  });

  document.getElementById("closePhotoLightbox")?.addEventListener("click", () => {
    photoLightbox.hidden = true;
    lightboxImg.src = "";
  });

  photoLightbox.addEventListener("click", (e) => {
    if (e.target === photoLightbox) {
      photoLightbox.hidden = true;
      lightboxImg.src = "";
    }
  });
}
