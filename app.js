const STORAGE_KEYS = {
  medicines: "sojal_pharmacy_medicines_v1",
  bills: "sojal_pharmacy_bills_v1",
  storeInfo: "sojal_pharmacy_store_info_v2",
  users: "sojal_pharmacy_users_v1",
  orders: "sojal_pharmacy_orders_v1",
  session: "sojal_pharmacy_session_v1",
  adminCred: "sojal_pharmacy_admin_cred_v1",
};

const DEFAULT_ADMIN_CRED = {
  id: "sojal-owner",
  salt: "sph-owner-salt-2026",
  passHash: "", // Computed lazily on first check via SHA-256
  name: "Owner (Sojal Pharmacy)",
};
const DEFAULT_ADMIN_INIT_PASS = "Sojal@2026";
let ADMIN_CRED = loadJSON(STORAGE_KEYS.adminCred, DEFAULT_ADMIN_CRED);

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 30 * 1000;
const ADMIN_SESSION_TTL = 2 * 60 * 60 * 1000;
const CUSTOMER_SESSION_TTL = 24 * 60 * 60 * 1000;
const MAX_UPLOAD_BYTES = 2 * 1024 * 1024;
let failedLoginAttempts = 0;
let lockoutUntil = 0;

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

let storeInfo = loadJSON(STORAGE_KEYS.storeInfo, DEFAULT_STORE_INFO);
let medicines = loadJSON(STORAGE_KEYS.medicines, DEFAULT_MEDICINES);
let bills = loadJSON(STORAGE_KEYS.bills, []);
let users = loadJSON(STORAGE_KEYS.users, []);
let orders = loadJSON(STORAGE_KEYS.orders, []);
let session = loadJSON(STORAGE_KEYS.session, null); // null | { role: 'admin'|'customer', id, name, phone, address }
let cart = []; // Admin POS bill cart
let orderCart = []; // Customer online order cart

function loadJSON(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : structuredClone(fallback);
  } catch {
    return structuredClone(fallback);
  }
}

function saveJSON(key, value) {
  localStorage.setItem(key, JSON.stringify(value));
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
    saveJSON(STORAGE_KEYS.session, null);
    return false;
  }
  return true;
}

function isCustomer() {
  if (!session || session.role !== "customer") return false;
  if (session.createdAt && Date.now() - session.createdAt > CUSTOMER_SESSION_TTL) {
    session = null;
    saveJSON(STORAGE_KEYS.session, null);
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
  const query = document.getElementById("stockSearch").value.trim().toLowerCase();
  const cat = document.getElementById("stockCategoryFilter").value;
  const adminView = isAdmin();

  const filtered = medicines.filter((m) => {
    const matchCat = cat === "ALL" || m.category === cat;
    const matchText =
      !query ||
      m.name.toLowerCase().includes(query) ||
      m.category.toLowerCase().includes(query) ||
      (adminView && m.batch.toLowerCase().includes(query));
    return matchCat && matchText;
  });

  const tbody = document.getElementById("stockTableBody");
  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No matching medicines found.</td></tr>`;
  } else {
    tbody.innerHTML = filtered
      .map((m) => {
        const pillClass = m.qty === 0 ? "qty-pill out" : m.qty <= 10 ? "qty-pill low" : "qty-pill";
        const pillText = m.qty === 0 ? "Out of Stock" : `${m.qty} units`;
        const actions = adminView
          ? `
            <button type="button" class="btn btn-outline btn-sm" onclick="addMedicineToCart('${m.id}', 1)" ${m.qty === 0 ? "disabled" : ""}>+ Bill</button>
            <button type="button" class="btn btn-danger-ghost" onclick="removeMedicine('${m.id}')">Remove</button>
          `
          : `
            <button type="button" class="btn btn-primary btn-sm" onclick="addToOrderCart('${m.id}')" ${m.qty === 0 ? "disabled" : ""}>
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
  }

  document.getElementById("statTotalMeds").textContent = medicines.length;
  document.getElementById("statTotalQty").textContent = medicines.reduce((s, m) => s + Number(m.qty || 0), 0);
  document.getElementById("statPendingOrders").textContent = orders.filter((o) => o.status === "Pending").length;

  const select = document.getElementById("billMedSelect");
  const available = medicines.filter((m) => m.qty > 0);
  select.innerHTML = available.length
    ? available.map((m) => `<option value="${m.id}">${escapeHtml(m.name)} — ${formatMoney(m.price)} (Stock: ${m.qty})</option>`).join("")
    : `<option value="">No stock available</option>`;
}

/* Customer Order Cart */
window.addToOrderCart = function (id) {
  const med = medicines.find((m) => m.id === id);
  if (!med || med.qty <= 0) return;
  const existing = orderCart.find((i) => i.id === id);
  if (existing) {
    existing.qty += 1;
  } else {
    orderCart.push({ id: med.id, name: med.name, price: med.price, qty: 1 });
  }
  updateOrderCartCount();
  showToast(`${med.name} added to your order cart.`);
};

window.updateOrderCartQty = function (id, delta) {
  const item = orderCart.find((i) => i.id === id);
  if (!item) return;
  item.qty += delta;
  if (item.qty <= 0) {
    orderCart = orderCart.filter((i) => i.id !== id);
  }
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
        <thead>
          <tr><th>Medicine</th><th>Price</th><th>Qty</th><th class="text-right">Total</th></tr>
        </thead>
        <tbody>
          ${orderCart
            .map(
              (item) => `
              <tr>
                <td><strong>${escapeHtml(item.name)}</strong></td>
                <td>${formatMoney(item.price)}</td>
                <td>
                  <div class="qty-stepper">
                    <button type="button" onclick="updateOrderCartQty('${item.id}', -1)">-</button>
                    <span>${item.qty}</span>
                    <button type="button" onclick="updateOrderCartQty('${item.id}', 1)">+</button>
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

function placeCustomerOrder() {
  if (orderCart.length === 0) {
    showToast("Your cart is empty.");
    return;
  }
  if (!isCustomer()) {
    closeModal("orderCartModal");
    openAuthModal("signupTab");
    showToast("Please create a Customer ID or Login to place your order.");
    return;
  }

  const total = orderCart.reduce((s, i) => s + i.price * i.qty, 0);
  const order = {
    orderId: `ORD-${String(orders.length + 1).padStart(4, "0")}`,
    date: new Date().toLocaleString("en-IN"),
    customerId: session.id,
    customerName: session.name,
    phone: session.phone,
    address: session.address,
    items: structuredClone(orderCart),
    total,
    status: "Pending",
  };
  orders.unshift(order);
  saveJSON(STORAGE_KEYS.orders, orders);
  orderCart = [];
  updateOrderCartCount();
  closeModal("orderCartModal");
  renderMyOrders();
  renderAdminOrders();
  renderStock();
  showToast(`Order ${order.orderId} placed successfully!`);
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

window.updateOrderStatus = function (orderId, newStatus) {
  if (!isAdmin()) return;
  if (!["Pending", "Confirmed", "Delivered"].includes(newStatus)) return;
  const ord = orders.find((o) => o.orderId === orderId);
  if (!ord) return;
  ord.status = newStatus;
  saveJSON(STORAGE_KEYS.orders, orders);
  renderAdminOrders();
  renderStock();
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
          <select class="status-select" onchange="updateOrderStatus('${o.orderId}', this.value)">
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
window.removeMedicine = function (id) {
  if (!isAdmin()) return;
  const med = medicines.find((m) => m.id === id);
  if (!med) return;
  if (!confirm(`Remove "${med.name}" from stock?`)) return;
  medicines = medicines.filter((m) => m.id !== id);
  cart = cart.filter((c) => c.id !== id);
  saveJSON(STORAGE_KEYS.medicines, medicines);
  renderStock();
  renderCart();
  showToast(`Removed ${med.name}`);
};

/* Admin POS Cart */
window.addMedicineToCart = function (id, qtyToAdd) {
  const med = medicines.find((m) => m.id === id);
  if (!med || med.qty <= 0) {
    showToast("Medicine is out of stock.");
    return;
  }
  const existing = cart.find((c) => c.id === id);
  const newQty = (existing ? existing.qty : 0) + qtyToAdd;
  if (newQty > med.qty) {
    showToast(`Only ${med.qty} units available in stock.`);
    return;
  }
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
              <button type="button" onclick="updateCartQty('${item.id}', -1)">-</button>
              <span>${item.qty}</span>
              <button type="button" onclick="updateCartQty('${item.id}', 1)">+</button>
            </div>
          </td>
          <td>${item.gst}%</td>
          <td>${formatMoney(item.price * item.qty)}</td>
          <td class="text-right"><button type="button" class="btn btn-danger-ghost" onclick="updateCartQty('${item.id}', -${item.qty})">&times;</button></td>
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

function generateBill() {
  if (!isAdmin()) return;
  if (cart.length === 0) return showToast("Add at least one medicine to generate a bill.");
  const customerName = document.getElementById("custName").value.trim() || "Walk-in Customer";
  const customerPhone = document.getElementById("custPhone").value.trim() || "-";
  const doctorName = document.getElementById("doctorName").value.trim() || "-";
  const paymentMode = document.getElementById("paymentMode").value;
  const totals = calculateTotals();

  cart.forEach((item) => {
    const med = medicines.find((m) => m.id === item.id);
    if (med) med.qty = Math.max(0, med.qty - item.qty);
  });
  saveJSON(STORAGE_KEYS.medicines, medicines);

  const invoiceNo = `SPH-${new Date().getFullYear()}-${String(bills.length + 1).padStart(4, "0")}`;
  const bill = {
    invoiceNo,
    date: new Date().toLocaleString("en-IN"),
    customerName,
    customerPhone,
    doctorName,
    paymentMode,
    items: structuredClone(cart),
    ...totals,
  };
  bills.unshift(bill);
  saveJSON(STORAGE_KEYS.bills, bills);

  cart = [];
  document.getElementById("custName").value = "";
  document.getElementById("custPhone").value = "";
  document.getElementById("doctorName").value = "";
  document.getElementById("billDiscount").value = "0";
  renderStock();
  renderCart();
  renderHistory();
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

/* File -> Data URL helper (type + size validated) */
function readFileAsDataURL(file) {
  return new Promise((resolve) => {
    if (!file) return resolve("");
    if (!file.type.startsWith("image/") || file.size > MAX_UPLOAD_BYTES) {
      showToast("Please upload a valid image under 2 MB.");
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

/* Secret keyboard shortcut for Owner Admin Login: Ctrl + Shift + A */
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

document.getElementById("logoutBtn").addEventListener("click", () => {
  session = null;
  saveJSON(STORAGE_KEYS.session, session);
  applyRoleMode();
  showToast("Logged out successfully.");
});
document.getElementById("switchToPublicBtn").addEventListener("click", () => {
  session = null;
  saveJSON(STORAGE_KEYS.session, session);
  applyRoleMode();
  showToast("Switched back to Public View.");
});

document.getElementById("openChangePassBtn").addEventListener("click", () => openModal("changePassModal"));

document.getElementById("changePassForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!isAdmin()) return;
  const currentPass = document.getElementById("cpCurrentPass").value;
  const newId = document.getElementById("cpNewId").value.trim();
  const newPass = document.getElementById("cpNewPass").value;
  const confirmPass = document.getElementById("cpConfirmPass").value;

  const salt = ADMIN_CRED.salt || DEFAULT_ADMIN_CRED.salt;
  const expectedHash = ADMIN_CRED.passHash || (await hashPassword(DEFAULT_ADMIN_INIT_PASS, salt));
  const currentHash = await hashPassword(currentPass, salt);
  if (currentHash !== expectedHash) {
    showToast("Current password is incorrect.");
    return;
  }
  if (newPass !== confirmPass) {
    showToast("New passwords do not match.");
    return;
  }

  const nextSalt = generateSalt();
  ADMIN_CRED = {
    id: newId || ADMIN_CRED.id,
    salt: nextSalt,
    passHash: await hashPassword(newPass, nextSalt),
    name: ADMIN_CRED.name,
  };
  saveJSON(STORAGE_KEYS.adminCred, ADMIN_CRED);
  e.target.reset();
  closeModal("changePassModal");
  showToast("Admin ID & Password updated successfully!");
});

document.getElementById("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (Date.now() < lockoutUntil) {
    const secs = Math.ceil((lockoutUntil - Date.now()) / 1000);
    showToast(`Too many attempts. Try again in ${secs}s.`);
    return;
  }

  const id = document.getElementById("loginId").value.trim();
  const pass = document.getElementById("loginPass").value;

  // Admin check (SHA-256 salted hash, migrates legacy plaintext if present)
  if (!ADMIN_CRED.passHash && ADMIN_CRED.pass) {
    const mSalt = generateSalt();
    ADMIN_CRED = { id: ADMIN_CRED.id, salt: mSalt, passHash: await hashPassword(ADMIN_CRED.pass, mSalt), name: ADMIN_CRED.name };
    saveJSON(STORAGE_KEYS.adminCred, ADMIN_CRED);
  }
  const adminSalt = ADMIN_CRED.salt || DEFAULT_ADMIN_CRED.salt;
  const adminExpected = ADMIN_CRED.passHash || (await hashPassword(DEFAULT_ADMIN_INIT_PASS, adminSalt));
  const adminGiven = await hashPassword(pass, adminSalt);

  if (id.toLowerCase() === ADMIN_CRED.id.toLowerCase() && adminGiven === adminExpected) {
    failedLoginAttempts = 0;
    lockoutUntil = 0;
    session = { role: "admin", id: ADMIN_CRED.id, name: ADMIN_CRED.name, createdAt: Date.now() };
    saveJSON(STORAGE_KEYS.session, session);
    e.target.reset();
    closeModal("authModal");
    applyRoleMode();
    showToast("Owner Admin Mode enabled!");
    return;
  }

  const user = users.find((u) => u.phone.toLowerCase() === id.toLowerCase());
  let userOk = false;
  if (user) {
    if (user.passHash && user.salt) {
      userOk = (await hashPassword(pass, user.salt)) === user.passHash;
    } else if (user.pass) {
      userOk = user.pass === pass;
    }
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
  session = { role: "customer", id: user.id, name: user.name, phone: user.phone, address: user.address, createdAt: Date.now() };
  saveJSON(STORAGE_KEYS.session, session);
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
  if (users.some((u) => u.phone.toLowerCase() === phone.toLowerCase())) {
    showToast("Account with this mobile/email already exists. Please login.");
    return;
  }
  const salt = generateSalt();
  const passHash = await hashPassword(pass, salt);
  const user = { id: `u${Date.now()}`, name, phone, address, salt, passHash };
  users.push(user);
  saveJSON(STORAGE_KEYS.users, users);
  session = { role: "customer", id: user.id, name, phone, address, createdAt: Date.now() };
  saveJSON(STORAGE_KEYS.session, session);
  e.target.reset();
  closeModal("authModal");
  applyRoleMode();
  showToast("Customer ID created! You can now place orders.");
});

document.getElementById("openAddMedBtn").addEventListener("click", () => openModal("addMedModal"));
document.getElementById("addMedForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const med = {
    id: `m${Date.now()}`,
    name: document.getElementById("medName").value.trim(),
    category: document.getElementById("medCategory").value,
    batch: document.getElementById("medBatch").value.trim(),
    expiry: document.getElementById("medExpiry").value.trim(),
    price: Number(document.getElementById("medPrice").value),
    qty: Number(document.getElementById("medQty").value),
    gst: Number(document.getElementById("medGst").value),
  };
  medicines.unshift(med);
  saveJSON(STORAGE_KEYS.medicines, medicines);
  e.target.reset();
  closeModal("addMedModal");
  renderStock();
  showToast(`${med.name} added to stock.`);
});

document.getElementById("editStoreInfoBtn").addEventListener("click", () => {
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
  saveJSON(STORAGE_KEYS.storeInfo, storeInfo);
  renderStoreInfo();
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

/* Initial Render */
renderStoreInfo();
applyRoleMode();
renderCart();
renderHistory();
updateOrderCartCount();
