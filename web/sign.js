/**
 * Web Signer — Giao diện người nhận (liên kết ký /s/<token>).
 *
 * Người nhận (người ký hoặc người duyệt) chỉ tương tác với tài liệu của họ.
 * pdf.js nạp từ /vendor/pdfjs cục bộ (không dùng CDN, không eval).
 */
import * as pdfjs from "/vendor/pdfjs/pdf.min.mjs";

pdfjs.GlobalWorkerOptions.workerSrc = "/vendor/pdfjs/pdf.worker.min.mjs";

const TOKEN = location.pathname.startsWith("/s/")
  ? decodeURIComponent(location.pathname.slice(3))
  : null;

if (window.self !== window.top) {
  document.body.classList.add("embedded");
}

const $ = (id) => document.getElementById(id);
const ui = {
  // Topbar
  docName: $("doc-name"),
  docStatus: $("doc-status"),
  btnVerify: $("btn-verify"),
  btnDownload: $("btn-download"),

  // Viewer
  viewer: $("viewer"),
  pages: $("pages"),
  pageInfo: $("page-info"),
  emptyState: $("empty-state"),
  emptyText: $("empty-text"),
  placeHint: $("place-hint"),
  btnPlace: $("btn-place"),
  btnClearBox: $("btn-clear-box"),
  zoomLevel: $("zoom-level"),
  zoomIn: $("zoom-in"),
  zoomOut: $("zoom-out"),
  zoomFit: $("zoom-fit"),

  // Doc Info Card
  docInfoCard: $("doc-info-card"),
  docCardTitle: $("doc-card-title"),
  docOrgRow: $("doc-org-row"),
  docOrgName: $("doc-org-name"),
  docMsgBox: $("doc-msg-box"),
  docMsgText: $("doc-msg-text"),
  recipientsList: $("recipients-list"),

  // Turn Card
  turnCard: $("turn-card"),
  turnInfo: $("turn-info"),

  // Approver
  approverCard: $("approver-card"),
  btnApprove: $("btn-approve"),
  btnDeclineApprover: $("btn-decline-approver"),
  approverStatus: $("approver-status"),

  // Signer: Step 1 Agent
  stepAgent: $("step-agent"),
  agentStatus: $("agent-status"),
  agentInstruction: $("agent-instruction"),
  deviceInfo: $("device-info"),
  forgetDevice: $("btn-forget-device"),
  manualPair: $("manual-pair"),
  agentCode: $("agent-code"),
  btnConnect: $("btn-connect"),
  // Signer: Step Handwrite
  stepHandwrite: $("step-handwrite"),
  stepHandwriteTitle: $("step-handwrite-title"),
  sigPad: $("sig-pad"),
  sigPadPlaceholder: $("sig-pad-placeholder"),
  btnPadClear: $("btn-pad-clear"),
  sigUploadInput: $("sig-upload-input"),
  padStatus: $("pad-status"),

  // Signer: Step 2 Cert
  stepCert: $("step-cert"),
  certList: $("cert-list"),

  // Signer: Step Place & Style
  stepPlace: $("step-place"),
  stepPlaceNum: $("step-place-num"),
  stepPlaceText: $("step-place-text"),
  fieldFixedNotice: $("field-fixed-notice"),
  sizeControlGroup: $("size-control-group"),
  size: $("sign-size"),
  digitalStampOptions: $("digital-stamp-options"),
  color: $("sign-color"),
  border: $("sign-border"),
  check: $("sign-check"),
  logoInput: $("logo-input"),
  btnLogoClear: $("btn-logo-clear"),
  logoStatus: $("logo-status"),
  previewStage: $("preview-stage"),
  boxInfo: $("box-info"),
  iframePairHint: $("iframe-pair-hint"),

  // Signer: Action
  signerActionCard: $("signer-action-card"),
  btnSign: $("btn-sign"),
  btnHandwrite: $("btn-handwrite"),
  btnDeclineSigner: $("btn-decline-signer"),
  signStatus: $("sign-status"),
  profileHint: $("profile-hint"),

  // Verify
  verifyCard: $("verify-card"),
  verifyResult: $("verify-result"),

  // Decline Dialog
  declineDialog: $("decline-dialog"),
  declineForm: $("decline-form"),
  declineReason: $("decline-reason"),
  declineError: $("decline-error"),
  btnDeclineCancel: $("btn-decline-cancel"),
  btnDeclineConfirm: $("btn-decline-confirm"),

  // Toasts
  toasts: $("toasts"),
};

const BOX_SIZES = {
  nho: [140, 76],
  chuan: [165, 90],
  lon: [190, 104],
  rong: [220, 120],
};

const COLOR_HEX = {
  "xanh-duong": "#143a7a",
  "xanh-la": "#1c7a3d",
  do: "#a11c1c",
  den: "#111111",
};

const MIN_SCALE = 0.4;
const MAX_SCALE = 3;

const DOC_STATUS_MAP = {
  draft: { text: "Bản nháp", class: "draft" },
  in_progress: { text: "Đang ký", class: "in_progress" },
  completed: { text: "Hoàn tất", class: "completed" },
  declined: { text: "Bị từ chối", class: "declined" },
  voided: { text: "Đã huỷ", class: "voided" },
  expired: { text: "Hết hạn", class: "expired" },
};

const state = {
  token: TOKEN,
  doc: null,
  recipient: null,
  turn: null,
  profile: null,
  timestamping: false,
  pdf: null,
  pages: [],
  scale: 1.3,
  placing: false,
  box: null, // { page: 0-based, rect: [x1, y1, x2, y2] điểm PDF }
  fixedField: false,
  certId: null,
  cert: null,
  hasLogo: false,
  logoVersion: 0,
  pairingCode: null,
  certSignature: null,
  handwriteImage: null,
  embedOrigins: [],
};

let ghost = null;

// --------------------------------------------------------------------------
// Tiện ích
// --------------------------------------------------------------------------

function setStatus(el, text, kind = "muted") {
  if (!el) return;
  el.className = `status ${kind}`;
  el.textContent = text;
}

function toast(text, kind = "ok") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = text;
  ui.toasts.appendChild(el);
  setTimeout(() => el.classList.add("out"), 3200);
  setTimeout(() => el.remove(), 3600);
}

function postToParent(type) {
  if (window.self === window.top) return;
  const origins = state.embedOrigins || [];
  if (!origins.length) return;
  const msg = {
    source: "websigner",
    type,
    document_id: state.doc?.id,
    recipient_id: state.recipient?.id,
    document_status: state.doc?.status,
  };
  for (const origin of origins) {
    try {
      window.parent.postMessage(msg, origin);
    } catch {}
  }
}

async function api(path, options = {}) {
  const response = await fetch(path, options);
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    let code = null;
    try {
      const err = await response.json();
      detail = err.detail || detail;
      code = err.code || null;
    } catch {}
    if (Array.isArray(detail)) {
      detail = detail.map((e) => e.msg || JSON.stringify(e)).join(", ");
    } else if (typeof detail !== "string") {
      detail = JSON.stringify(detail);
    }
    const error = new Error(detail);
    error.status = response.status;
    error.code = code;
    throw error;
  }
  return response.status === 204 ? null : response.json();
}

function handleError(error, statusEl) {
  let msg = error.message;
  if (error.code === "wrong_signer") {
    const expected = state.recipient?.tax_code
      ? `MST ${state.recipient.tax_code}`
      : state.recipient?.name || "";
    msg = `Chứng thư số không khớp với người nhận được chỉ định (cần chứng thư của ${expected}). Vui lòng kiểm tra lại USB token đang cắm.`;
  }
  if (statusEl) setStatus(statusEl, msg, "err");
  toast(msg, "err");
}

function formatDateTime(isoStr) {
  if (!isoStr) return "";
  try {
    const d = new Date(isoStr);
    return new Intl.DateTimeFormat("vi-VN", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).format(d);
  } catch {
    return isoStr.replace("T", " ").slice(0, 16);
  }
}

function formatDateOnly(isoStr) {
  if (!isoStr) return "";
  try {
    const d = new Date(isoStr);
    return new Intl.DateTimeFormat("vi-VN", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    }).format(d);
  } catch {
    return isoStr.slice(0, 10);
  }
}

function nowStamp() {
  const now = new Date();
  const p = (v) => String(v).padStart(2, "0");
  const offset = -now.getTimezoneOffset();
  const sign = offset < 0 ? "-" : "+";
  const abs = Math.abs(offset);
  return (
    `${p(now.getDate())}/${p(now.getMonth() + 1)}/${now.getFullYear()} ` +
    `${p(now.getHours())}:${p(now.getMinutes())}:${p(now.getSeconds())} ` +
    `${sign}${p(Math.floor(abs / 60))}${p(abs % 60)}`
  );
}

// --------------------------------------------------------------------------
// Hiển thị thông tin tài liệu & danh sách người nhận
// --------------------------------------------------------------------------

function renderDocumentInfo() {
  if (!state.doc) return;

  const title = state.doc.title || state.doc.filename || "Tài liệu";
  ui.docName.textContent = title;
  ui.docCardTitle.textContent = title;

  const sInfo = DOC_STATUS_MAP[state.doc.status] || {
    text: state.doc.status,
    class: "draft",
  };
  ui.docStatus.hidden = false;
  ui.docStatus.textContent = sInfo.text;
  ui.docStatus.className = `badge ${sInfo.class}`;

  const canDownload = state.doc.status === "completed" || (state.doc.revision || 0) > 0;
  ui.btnDownload.hidden = !canDownload;
  if (canDownload) {
    ui.btnDownload.href = `/api/sign/${state.token}/file?download=true`;
  }

  if (state.doc.organization) {
    ui.docOrgRow.hidden = false;
    ui.docOrgName.textContent = state.doc.organization;
  } else {
    ui.docOrgRow.hidden = true;
  }

  if (state.doc.message) {
    ui.docMsgBox.hidden = false;
    ui.docMsgText.textContent = state.doc.message;
  } else {
    ui.docMsgBox.hidden = true;
  }

  renderRecipientsList();
}

function renderRecipientsList() {
  if (!state.doc?.recipients) {
    ui.recipientsList.replaceChildren();
    return;
  }

  ui.recipientsList.replaceChildren(
    ...state.doc.recipients.map((r) => {
      const isYou = r.id === state.recipient?.id;
      const item = document.createElement("div");
      item.className = `recipient-item${isYou ? " current-user" : ""}`;

      const top = document.createElement("div");
      top.className = "recipient-top";

      const nameWrap = document.createElement("div");
      nameWrap.className = "recipient-name-wrap";

      const order = document.createElement("span");
      order.className = "recipient-order";
      order.textContent = String(r.order);
      nameWrap.appendChild(order);

      const name = document.createElement("span");
      name.className = "recipient-name";
      name.textContent = r.name;
      nameWrap.appendChild(name);

      if (isYou) {
        const you = document.createElement("span");
        you.className = "badge you";
        you.textContent = "Bạn";
        nameWrap.appendChild(you);
      }
      top.appendChild(nameWrap);

      const roleBadge = document.createElement("span");
      roleBadge.className = "badge role-badge";
      roleBadge.textContent =
        r.role === "approver"
          ? "Duyệt"
          : r.method === "handwritten"
            ? "Ký tay"
            : "Ký số";
      top.appendChild(roleBadge);
      item.appendChild(top);

      const detail = document.createElement("div");
      detail.className = "recipient-detail";

      if (r.tax_code) {
        const mst = document.createElement("span");
        mst.className = "recipient-tax";
        mst.textContent = `MST: ${r.tax_code}`;
        detail.appendChild(mst);
      }

      const statusRow = document.createElement("span");
      let statusText = "";
      let statusTone = "muted";
      if (r.status === "signed") {
        const isHandwritten = r.signature?.profile === "handwritten" || r.method === "handwritten";
        statusText = `Đã ${isHandwritten ? "ký tay" : "ký"}${r.acted_at ? " lúc " + formatDateTime(r.acted_at) : ""}`;
        statusTone = "ok";
      } else if (r.status === "approved") {
        statusText = `Đã duyệt${r.acted_at ? " lúc " + formatDateTime(r.acted_at) : ""}`;
        statusTone = "ok";
      } else if (r.status === "declined") {
        statusText = `Đã từ chối${r.acted_at ? " lúc " + formatDateTime(r.acted_at) : ""}`;
        statusTone = "err";
      } else {
        statusText = r.role === "approver" ? "Chờ duyệt" : "Chờ ký";
      }
      statusRow.className = `status ${statusTone}`;
      statusRow.style.margin = "0";
      statusRow.textContent = statusText;
      detail.appendChild(statusRow);

      if (r.status === "declined" && r.decline_reason) {
        const reasonEl = document.createElement("span");
        reasonEl.className = "decline-msg";
        reasonEl.textContent = `Lý do: ${r.decline_reason}`;
        detail.appendChild(reasonEl);
      }

      item.appendChild(detail);
      return item;
    }),
  );
}

// --------------------------------------------------------------------------
// Lượt xử lý & vai trò (Approver / Signer)
// --------------------------------------------------------------------------

function applyTurn() {
  const turn = state.turn;
  const r = state.recipient;
  if (!turn || !r) return;

  ui.turnCard.hidden = false;

  if (turn.can_act) {
    if (r.role === "approver") {
      setStatus(ui.turnInfo, "Đến lượt bạn duyệt tài liệu này. Vui lòng xem kỹ nội dung trước khi duyệt.", "ok");
      ui.approverCard.hidden = false;
      ui.btnApprove.disabled = false;
      ui.btnDeclineApprover.disabled = false;

      // Ẩn toàn bộ UI ký
      ui.stepAgent.hidden = true;
      ui.stepCert.hidden = true;
      ui.stepHandwrite.hidden = true;
      ui.stepPlace.hidden = true;
      ui.signerActionCard.hidden = true;
      ui.btnPlace.hidden = true;
      ui.btnClearBox.hidden = true;
      ui.btnSign.hidden = true;
      ui.btnHandwrite.hidden = true;
    } else {
      // Role signer
      ui.approverCard.hidden = true;
      ui.signerActionCard.hidden = false;
      ui.btnDeclineSigner.disabled = false;

      const isHandwritten = r.method === "handwritten";
      if (isHandwritten) {
        ui.stepAgent.hidden = true;
        ui.stepCert.hidden = true;
        ui.digitalStampOptions.hidden = true;
        ui.stepHandwrite.hidden = false;
        ui.btnSign.hidden = true;
        ui.btnHandwrite.hidden = false;
        ui.profileHint.hidden = true;

        if (r.field) {
          state.fixedField = true;
          state.box = { page: r.field.page, rect: r.field.box };
          ui.fieldFixedNotice.hidden = false;
          ui.fieldFixedNotice.textContent = `Vị trí ô ký đã được chỉ định sẵn tại trang ${r.field.page + 1} của tài liệu. Ô lệch thì kéo để căn chỉnh lại.`;
          ui.sizeControlGroup.hidden = true;
          ui.stepPlace.hidden = true;
          ui.btnPlace.hidden = true;
          ui.btnClearBox.hidden = true;
          setStatus(ui.turnInfo, "Đến lượt bạn ký tài liệu. Vẽ chữ ký tay vào khung bên dưới để tiếp tục.", "ok");
        } else {
          state.fixedField = false;
          ui.fieldFixedNotice.hidden = true;
          ui.sizeControlGroup.hidden = false;
          ui.stepPlace.hidden = false;
          if (ui.stepPlaceNum) ui.stepPlaceNum.textContent = "2";
          if (ui.stepPlaceText) ui.stepPlaceText.textContent = "Vị trí ô ký";
          ui.btnPlace.hidden = false;
          ui.btnPlace.disabled = false;
          setStatus(ui.turnInfo, "Đến lượt bạn ký tài liệu. Làm theo các bước dưới đây để vẽ chữ ký và đặt trên tài liệu.", "ok");
        }
        requestAnimationFrame(() => resizePadCanvas());
      } else {
        // Digital signing (token)
        ui.stepAgent.hidden = false;
        ui.stepCert.hidden = false;
        ui.digitalStampOptions.hidden = false;
        ui.stepHandwrite.hidden = true;
        ui.btnSign.hidden = false;
        ui.btnHandwrite.hidden = true;
        ui.profileHint.hidden = true;

        if (r.field) {
          state.fixedField = true;
          state.box = { page: r.field.page, rect: r.field.box };
          ui.fieldFixedNotice.hidden = false;
          ui.fieldFixedNotice.textContent = `Vị trí ô ký đã được chỉ định sẵn tại trang ${r.field.page + 1} của tài liệu. Ô lệch thì kéo để căn chỉnh lại.`;
          ui.sizeControlGroup.hidden = true;
          ui.btnPlace.hidden = true;
          ui.btnClearBox.hidden = true;
          ui.stepPlace.hidden = false;
          if (ui.stepPlaceNum) ui.stepPlaceNum.textContent = "3";
          if (ui.stepPlaceText) ui.stepPlaceText.textContent = "Hình thức chữ ký";
          setStatus(ui.turnInfo, "Đến lượt bạn ký tài liệu. Làm theo các bước dưới đây để kết nối USB token và ký số.", "ok");
        } else {
          state.fixedField = false;
          ui.fieldFixedNotice.hidden = true;
          ui.sizeControlGroup.hidden = false;
          ui.btnPlace.hidden = false;
          ui.btnPlace.disabled = false;
          ui.stepPlace.hidden = false;
          if (ui.stepPlaceNum) ui.stepPlaceNum.textContent = "3";
          if (ui.stepPlaceText) ui.stepPlaceText.textContent = "Vị trí & hình thức chữ ký";
          setStatus(ui.turnInfo, "Đến lượt bạn ký tài liệu. Làm theo các bước dưới đây để kết nối USB token và ký số.", "ok");
        }
      }
      updateCanSign();
    }
  } else {
    // Không thể thao tác
    ui.approverCard.hidden = true;
    ui.stepAgent.hidden = true;
    ui.stepCert.hidden = true;
    ui.stepHandwrite.hidden = true;
    ui.stepPlace.hidden = true;
    ui.signerActionCard.hidden = true;
    ui.btnPlace.hidden = true;
    ui.btnClearBox.hidden = true;
    ui.btnSign.hidden = true;
    ui.btnHandwrite.hidden = true;

    if (r.role === "signer" && r.field && r.status === "pending") {
      state.fixedField = true;
      state.box = { page: r.field.page, rect: r.field.box };
    }

    const waiting = turn.waiting_for?.length
      ? turn.waiting_for.join(", ")
      : "người trước";
    const actedTime = r.acted_at ? formatDateTime(r.acted_at) : "";

    const reasonMessages = {
      not_your_turn: `Đang chờ ${waiting} ký trước. Bạn sẽ nhận được thông báo khi đến lượt.`,
      already_acted:
        r.status === "approved"
          ? `Bạn đã duyệt tài liệu này${actedTime ? " lúc " + actedTime : ""}.`
          : r.status === "signed"
            ? ((r.signature?.profile === "handwritten" || r.method === "handwritten")
                ? `Bạn đã ký tay tài liệu này${actedTime ? " lúc " + actedTime : ""}.`
                : `Bạn đã ký tài liệu này${actedTime ? " lúc " + actedTime : ""}.`)
            : r.status === "declined"
              ? `Bạn đã từ chối tài liệu này${actedTime ? " lúc " + actedTime : ""}.`
              : "Bạn đã xử lý tài liệu này rồi.",
      document_completed: "Tài liệu đã hoàn tất ký bởi tất cả các bên.",
      document_declined: "Tài liệu này đã bị từ chối ký.",
      document_voided: `Tài liệu đã bị huỷ${state.doc.void_reason ? `: ${state.doc.void_reason}` : ""}.`,
      document_expired: "Tài liệu đã hết thời hạn ký.",
    };

    const tone =
      turn.reason === "not_your_turn"
        ? "busy"
        : turn.reason === "already_acted" || turn.reason === "document_completed"
          ? "ok"
          : "err";

    setStatus(
      ui.turnInfo,
      reasonMessages[turn.reason] || turn.reason || "Tài liệu ở chế độ chỉ xem.",
      tone,
    );
  }
}

// --------------------------------------------------------------------------
// Mở tài liệu & Nạp PDF
// --------------------------------------------------------------------------

async function openDocument() {
  if (!state.token) {
    ui.emptyState.hidden = false;
    ui.emptyText.textContent = "Không tìm thấy mã liên kết ký (/s/<token>).";
    return;
  }

  try {
    const data = await api(`/api/sign/${state.token}`);
    state.doc = data.document;
    state.recipient = data.recipient;
    state.turn = data.turn;
    state.profile = data.profile;
    state.embedOrigins = data.embed_origins || [];

    renderDocumentInfo();
    applyTurn();
    postToParent("websigner.loaded");
    ui.btnVerify.disabled = false;
    ui.emptyState.hidden = true;
    await loadPdf();
    await refreshLogo();
  } catch (error) {
    ui.emptyState.hidden = false;
    ui.emptyText.textContent = error.message;
    toast(error.message, "err");
  }
}

async function loadPdf() {
  const url = `/api/sign/${state.token}/file?r=${state.doc?.revision || 0}`;
  state.pdf = await pdfjs.getDocument({
    url,
    withCredentials: true,
    isEvalSupported: false,
  }).promise;

  await layoutPages();
  if (window.innerWidth <= 768 || (ui.pages.clientWidth > 0 && ui.pages.clientWidth < 650)) {
    fitWidth();
  }
  drawBox();
  updateBoxInfo();

  if (state.fixedField && state.box) {
    setTimeout(scrollToBox, 150);
  }
}

async function handleActionResult(payload) {
  const oldRevision = state.doc?.revision;
  state.doc = payload.document;
  state.recipient = payload.recipient;
  state.turn = payload.turn;
  if (payload.profile) state.profile = payload.profile;
  if (payload.embed_origins) state.embedOrigins = payload.embed_origins;

  renderDocumentInfo();
  applyTurn();
  if (payload.document.revision !== oldRevision) {
    await loadPdf();
  } else {
    drawBox();
    updateBoxInfo();
  }
}

// --------------------------------------------------------------------------
// Viewer cuộn liên tục (Continuous-scroll lazy viewer)
// --------------------------------------------------------------------------

const visibility = new IntersectionObserver(
  (entries) => {
    for (const entry of entries) {
      const item = state.pages[Number(entry.target.dataset.index)];
      if (entry.isIntersecting && item) renderPage(item);
    }
  },
  { root: ui.pages, rootMargin: "400px 0px" },
);

async function layoutPages() {
  visibility.disconnect();
  ui.pages.replaceChildren();
  state.pages = [];

  for (let num = 1; num <= state.pdf.numPages; num++) {
    const page = await state.pdf.getPage(num);
    const holder = document.createElement("div");
    holder.className = "page";
    holder.dataset.index = String(num - 1);

    const label = document.createElement("div");
    label.className = "page-label";
    label.textContent = String(num);

    const canvas = document.createElement("canvas");
    const overlay = document.createElement("div");
    overlay.className = "overlay";

    holder.append(canvas, overlay, label);
    ui.pages.appendChild(holder);

    const item = { num, page, holder, canvas, overlay, viewport: null };
    state.pages.push(item);
    sizePage(item);
    visibility.observe(holder);
  }
  updatePageInfo();
  updateZoomLabel();
}

function sizePage(item) {
  const viewport = item.page.getViewport({ scale: state.scale });
  item.viewport = viewport;
  item.rendered = false;
  item.holder.style.width = `${Math.floor(viewport.width)}px`;
  item.holder.style.height = `${Math.floor(viewport.height)}px`;
  item.canvas.style.width = `${Math.floor(viewport.width)}px`;
  item.canvas.style.height = `${Math.floor(viewport.height)}px`;
}

async function renderPage(item) {
  if (item.rendered) return;
  item.rendered = true;
  const viewport = item.viewport;
  const dpr = window.devicePixelRatio || 1;
  item.canvas.width = Math.floor(viewport.width * dpr);
  item.canvas.height = Math.floor(viewport.height * dpr);

  const task = item.page.render({
    canvasContext: item.canvas.getContext("2d"),
    viewport,
    transform: dpr === 1 ? null : [dpr, 0, 0, dpr, 0, 0],
  });
  item.task = task;
  try {
    await task.promise;
  } catch {
    if (item.task === task) item.rendered = false;
  }
}

function setScale(scale) {
  state.scale = Math.min(MAX_SCALE, Math.max(MIN_SCALE, scale));
  for (const item of state.pages) {
    item.task?.cancel?.();
    sizePage(item);
  }
  for (const item of visiblePages()) renderPage(item);
  drawBox();
  updateZoomLabel();
}

function visiblePages() {
  const top = ui.pages.scrollTop - 400;
  const bottom = top + ui.pages.clientHeight + 800;
  return state.pages.filter(
    (item) =>
      item.holder.offsetTop + item.holder.offsetHeight >= top &&
      item.holder.offsetTop <= bottom,
  );
}

function fitWidth() {
  const first = state.pages[0];
  if (!first) return;
  const natural = first.page.getViewport({ scale: 1 }).width;
  const containerW = ui.pages.clientWidth > 0 ? ui.pages.clientWidth : window.innerWidth;
  const targetW = Math.max(260, containerW - 32);
  setScale(targetW / natural);
}

function updateZoomLabel() {
  ui.zoomLevel.textContent = `${Math.round(state.scale * 100)}%`;
}

function currentPageNumber() {
  const middle = ui.pages.scrollTop + ui.pages.clientHeight / 2;
  let current = 1;
  for (const item of state.pages) {
    if (item.holder.offsetTop <= middle) current = item.num;
  }
  return current;
}

function updatePageInfo() {
  if (!state.pdf) return;
  ui.pageInfo.textContent = `Trang ${currentPageNumber()} / ${state.pdf.numPages}`;
}

ui.pages.addEventListener("scroll", updatePageInfo, { passive: true });

// --------------------------------------------------------------------------
// Ô ký & Vị trí
// --------------------------------------------------------------------------

function boxSize() {
  return BOX_SIZES[ui.size.value] || BOX_SIZES.chuan;
}

function clampRect(item, x1, y1, width, height) {
  const [vx1, vy1, vx2, vy2] = item.page.view;
  const x = Math.min(Math.max(x1, vx1), Math.max(vx1, vx2 - width));
  const y = Math.min(Math.max(y1, vy1), Math.max(vy1, vy2 - height));
  return [x, y, x + width, y + height].map((v) => Math.round(v));
}

function placeBoxAt(item, clientX, clientY) {
  if (state.fixedField) return;
  const rect = item.overlay.getBoundingClientRect();
  const [px, py] = item.viewport.convertToPdfPoint(
    clientX - rect.left,
    clientY - rect.top,
  );
  const [w, h] = boxSize();
  state.box = {
    page: item.num - 1,
    rect: clampRect(item, px - w / 2, py - h / 2, w, h),
  };
  drawBox();
  updateBoxInfo();
}

function enablePlacing(on) {
  if (state.fixedField) return;
  state.placing = on && Boolean(state.turn?.can_act);
  ui.placeHint.hidden = !state.placing;
  ui.btnPlace.classList.toggle("active", state.placing);
  ui.btnPlace.textContent = state.placing ? "Huỷ đặt" : "Đặt ô ký";
  for (const item of state.pages) {
    item.overlay.classList.toggle("placing", state.placing);
  }
  if (!state.placing) removeGhost();
}

function removeGhost() {
  ghost?.remove();
  ghost = null;
}

function moveGhost(item, clientX, clientY) {
  if (!ghost) {
    ghost = document.createElement("div");
    ghost.className = "sig-box ghost";
    const isHandwritten = state.recipient?.method === "handwritten";
    ghost.appendChild(isHandwritten ? previewHandwriteNode() : previewNode());
  }
  const rect = item.overlay.getBoundingClientRect();
  const [w, h] = boxSize();
  const pw = w * state.scale;
  const ph = h * state.scale;
  ghost.style.width = `${pw}px`;
  ghost.style.height = `${ph}px`;
  ghost.style.left = `${clientX - rect.left - pw / 2}px`;
  ghost.style.top = `${clientY - rect.top - ph / 2}px`;
  applyPreviewScale(ghost, state.scale);
}

ui.pages.addEventListener("pointermove", (event) => {
  if (!state.placing) return;
  const item = pageOfEvent(event);
  if (item) moveGhost(item, event.clientX, event.clientY);
});

ui.pages.addEventListener("pointerdown", (event) => {
  if (!state.placing) return;
  const item = pageOfEvent(event);
  if (!item) return;
  event.preventDefault();
  placeBoxAt(item, event.clientX, event.clientY);
  enablePlacing(false);
  toast("Đã đặt ô ký — bạn có thể kéo để căn chỉnh lại vị trí.");
});

function pageOfEvent(event) {
  const holder = event.target.closest?.(".page");
  return holder ? state.pages[Number(holder.dataset.index)] : null;
}

function scrollToBox() {
  if (!state.box) return;
  const item = state.pages[state.box.page];
  if (!item || !item.holder) return;
  item.holder.scrollIntoView({ behavior: "smooth", block: "center" });
}

function drawBox() {
  for (const item of state.pages) {
    for (const node of item.overlay.querySelectorAll(".sig-box:not(.ghost)")) {
      node.remove();
    }
  }
  ui.btnClearBox.hidden = state.fixedField || !state.box;
  if (!state.box) return;

  const item = state.pages[state.box.page];
  if (!item) return;
  const [x1, y1, x2, y2] = state.box.rect;
  const [sx1, sy1] = item.viewport.convertToViewportPoint(x1, y2);
  const [sx2, sy2] = item.viewport.convertToViewportPoint(x2, y1);

  const div = document.createElement("div");
  const isPendingTarget = Boolean(state.turn?.can_act && state.recipient?.role === "signer");
  div.className = `sig-box${state.fixedField ? " fixed" : ""}${isPendingTarget ? " target" : ""}`;
  const width = Math.abs(sx2 - sx1);
  const height = Math.abs(sy2 - sy1);
  div.style.left = `${Math.min(sx1, sx2)}px`;
  div.style.top = `${Math.min(sy1, sy2)}px`;
  div.style.width = `${width}px`;
  div.style.height = `${height}px`;

  if (isPendingTarget) {
    const badge = document.createElement("div");
    badge.className = "sig-mark-badge";
    badge.textContent = "Ký tại đây";
    div.appendChild(badge);
  }

  const isHandwritten = state.recipient?.method === "handwritten";
  div.appendChild(isHandwritten ? previewHandwriteNode() : previewNode());

  if (!state.fixedField || isPendingTarget) {
    div.appendChild(handleNode());
    attachDrag(div, item);
  }

  applyPreviewScale(div, state.scale);
  item.overlay.appendChild(div);
}

function handleNode() {
  const grip = document.createElement("div");
  grip.className = "sig-grip";
  grip.textContent = "Kéo để chỉnh";
  return grip;
}

function attachDrag(div, item) {
  div.addEventListener("pointerdown", (event) => {
    if (state.placing) return;
    event.preventDefault();
    event.stopPropagation();
    div.setPointerCapture(event.pointerId);
    div.classList.add("dragging");

    const rect = item.overlay.getBoundingClientRect();
    const start = item.viewport.convertToPdfPoint(
      event.clientX - rect.left,
      event.clientY - rect.top,
    );
    const origin = state.box.rect.slice();
    const [w, h] = [origin[2] - origin[0], origin[3] - origin[1]];

    const move = (e) => {
      const now = item.viewport.convertToPdfPoint(
        e.clientX - rect.left,
        e.clientY - rect.top,
      );
      state.box.rect = clampRect(
        item,
        origin[0] + (now[0] - start[0]),
        origin[1] + (now[1] - start[1]),
        w,
        h,
      );
      const [sx1, sy1] = item.viewport.convertToViewportPoint(
        state.box.rect[0],
        state.box.rect[3],
      );
      div.style.left = `${sx1}px`;
      div.style.top = `${sy1}px`;
      updateBoxInfo();
    };

    const up = () => {
      div.classList.remove("dragging");
      div.removeEventListener("pointermove", move);
      div.removeEventListener("pointerup", up);
    };
    div.addEventListener("pointermove", move);
    div.addEventListener("pointerup", up);
  });
}

function previewNode() {
  const wrap = document.createElement("div");
  wrap.className = "sig-preview";
  wrap.style.color = COLOR_HEX[ui.color.value] || COLOR_HEX["xanh-duong"];
  wrap.classList.toggle("bordered", ui.border.checked);

  if (ui.check.checked && (state.cert || !state.turn?.can_act)) {
    const check = document.createElement("div");
    check.className = "sig-check";
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", "M3 13 L9 19 L21 5");
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", "#22b32a");
    path.setAttribute("stroke-width", "4");
    path.setAttribute("stroke-linecap", "round");
    path.setAttribute("stroke-linejoin", "round");
    svg.appendChild(path);
    check.appendChild(svg);
    wrap.appendChild(check);
  }

  if (state.hasLogo) {
    const logo = document.createElement("img");
    logo.className = "sig-logo";
    logo.src = `/api/sign/${state.token}/logo/image?t=${state.logoVersion || 0}`;
    logo.alt = "";
    wrap.appendChild(logo);
  }

  const text = document.createElement("div");
  text.className = "sig-text";
  if (state.hasLogo) text.classList.add("with-logo");

  const lines = state.cert
    ? [
        `Digitally signed by/Ký bởi: ${state.cert.subject}`,
        state.cert.tax_code ? `Tax code/MST: ${state.cert.tax_code}` : null,
        `Signing date/Ngày ký: ${nowStamp()}`,
      ].filter(Boolean)
    : ["Vị trí chữ ký số"];

  for (const line of lines) {
    const row = document.createElement("div");
    row.textContent = line;
    text.appendChild(row);
  }
  wrap.appendChild(text);
  return wrap;
}

function applyPreviewScale(node, scale) {
  const preview = node.classList.contains("sig-preview")
    ? node
    : node.querySelector(".sig-preview");
  if (preview) preview.style.fontSize = `${Math.max(5, 7 * scale)}px`;
}

function renderPreviewStage() {
  const [w, h] = state.box
    ? [
        state.box.rect[2] - state.box.rect[0],
        state.box.rect[3] - state.box.rect[1],
      ]
    : boxSize();

  const stage = ui.previewStage;
  const scale = (stage.clientWidth || 290) / w;
  stage.style.height = `${Math.round(h * scale)}px`;
  const node = previewNode();
  stage.replaceChildren(node);
  applyPreviewScale(node, scale);
}

function refreshPreview() {
  renderPreviewStage();
  drawBox();
  if (ghost) {
    const isHandwritten = state.recipient?.method === "handwritten";
    ghost.replaceChildren(isHandwritten ? previewHandwriteNode() : previewNode());
    applyPreviewScale(ghost, state.scale);
  }
}

function updateBoxInfo() {
  if (!state.doc) {
    setStatus(ui.boxInfo, "Chưa mở tài liệu.", "muted");
  } else if (!state.turn?.can_act) {
    setStatus(ui.boxInfo, "", "muted");
  } else if (!state.box) {
    setStatus(
      ui.boxInfo,
      "Chưa chọn vị trí. Bấm “Đặt ô ký” rồi bấm vào vị trí muốn ký trên tài liệu.",
      "muted",
    );
  } else if (state.fixedField) {
    setStatus(ui.boxInfo, "Ô ký đã được đặt sẵn. Có thể kéo ô (hoặc dùng phím mũi tên) để căn chỉnh lại trong cùng trang.", "ok");
  } else {
    setStatus(
      ui.boxInfo,
      `Ô ký được đặt tại trang ${state.box.page + 1}. Bạn có thể kéo ô ký để căn chỉnh lại vị trí.`,
      "ok",
    );
  }

  updateCanSign();
}

function updateCanSign() {
  if (state.recipient?.role !== "signer" || !state.turn?.can_act) {
    ui.btnSign.disabled = true;
    ui.btnHandwrite.disabled = true;
    return;
  }
  if (state.recipient?.method === "handwritten") {
    const hasImage = !isPadEmpty();
    const hasPlacement = state.fixedField || Boolean(state.box);
    ui.btnHandwrite.disabled = !(hasImage && hasPlacement);
  } else {
    const canSign = Boolean(
      state.box &&
        state.certId &&
        state.doc &&
        state.doc.status === "in_progress",
    );
    ui.btnSign.disabled = !canSign;
  }
}

// --------------------------------------------------------------------------
// Chữ ký tay (Handwritten signature pad)
// --------------------------------------------------------------------------

let padCanvas = null;
let padCtx = null;
let isDrawing = false;
let strokes = [];
let currentStroke = null;
let uploadedImage = null;
let uploadedImgObj = null;

function resizePadCanvas() {
  if (!padCanvas) return;
  const rect = padCanvas.getBoundingClientRect();
  const w = rect.width || 300;
  const h = rect.height || 160;
  const dpr = window.devicePixelRatio || 1;
  padCanvas.width = Math.round(w * dpr);
  padCanvas.height = Math.round(h * dpr);
  redrawPad();
}

function redrawPad() {
  if (!padCanvas || !padCtx) return;
  const dpr = window.devicePixelRatio || 1;
  padCtx.save();
  padCtx.setTransform(1, 0, 0, 1, 0, 0);
  padCtx.clearRect(0, 0, padCanvas.width, padCanvas.height);
  padCtx.scale(dpr, dpr);

  if (uploadedImage) {
    if (!uploadedImgObj || uploadedImgObj.src !== uploadedImage) {
      uploadedImgObj = new Image();
      uploadedImgObj.onload = () => redrawPad();
      uploadedImgObj.src = uploadedImage;
      padCtx.restore();
      return;
    }
    const rect = padCanvas.getBoundingClientRect();
    const padW = rect.width || 300;
    const padH = rect.height || 160;
    const imgW = uploadedImgObj.naturalWidth || uploadedImgObj.width;
    const imgH = uploadedImgObj.naturalHeight || uploadedImgObj.height;
    const imgRatio = imgW / imgH;
    const padRatio = padW / padH;
    let dw, dh;
    if (imgRatio > padRatio) {
      dw = padW * 0.9;
      dh = dw / imgRatio;
    } else {
      dh = padH * 0.9;
      dw = dh * imgRatio;
    }
    const dx = (padW - dw) / 2;
    const dy = (padH - dh) / 2;
    padCtx.drawImage(uploadedImgObj, dx, dy, dw, dh);
  } else {
    for (const stroke of strokes) {
      drawStroke(padCtx, stroke);
    }
  }
  padCtx.restore();
}

function drawStroke(ctx, points) {
  if (!points || points.length === 0) return;
  ctx.beginPath();
  ctx.strokeStyle = "#143a7a"; // mực xanh đậm
  ctx.lineWidth = 2.5;
  ctx.lineCap = "round";
  ctx.lineJoin = "round";

  if (points.length === 1) {
    ctx.arc(points[0].x, points[0].y, 1.25, 0, Math.PI * 2);
    ctx.fillStyle = "#143a7a";
    ctx.fill();
    return;
  }

  ctx.moveTo(points[0].x, points[0].y);
  for (let i = 1; i < points.length - 1; i++) {
    const midX = (points[i].x + points[i + 1].x) / 2;
    const midY = (points[i].y + points[i + 1].y) / 2;
    ctx.quadraticCurveTo(points[i].x, points[i].y, midX, midY);
  }
  ctx.lineTo(points[points.length - 1].x, points[points.length - 1].y);
  ctx.stroke();
}

function isPadEmpty() {
  return !uploadedImage && strokes.length === 0;
}

function updateHandwriteState() {
  const empty = isPadEmpty();
  if (ui.sigPadPlaceholder) {
    ui.sigPadPlaceholder.hidden = !empty;
  }
  if (!empty) {
    state.handwriteImage = uploadedImage || padCanvas.toDataURL("image/png");
  } else {
    state.handwriteImage = null;
  }
  updateCanSign();
  drawBox();
}

function onPadPointerDown(e) {
  e.preventDefault();
  try {
    padCanvas.setPointerCapture(e.pointerId);
  } catch {}
  isDrawing = true;
  uploadedImage = null;
  uploadedImgObj = null;
  if (ui.sigUploadInput) ui.sigUploadInput.value = "";
  setStatus(ui.padStatus, "", "muted");

  const rect = padCanvas.getBoundingClientRect();
  const pt = { x: e.clientX - rect.left, y: e.clientY - rect.top };
  currentStroke = [pt];
  strokes.push(currentStroke);
  redrawPad();
}

function onPadPointerMove(e) {
  if (!isDrawing || !currentStroke) return;
  e.preventDefault();
  const rect = padCanvas.getBoundingClientRect();
  const pt = { x: e.clientX - rect.left, y: e.clientY - rect.top };
  currentStroke.push(pt);
  redrawPad();
}

function onPadPointerUp(e) {
  if (!isDrawing) return;
  isDrawing = false;
  currentStroke = null;
  try {
    padCanvas.releasePointerCapture(e.pointerId);
  } catch {}
  updateHandwriteState();
}

function clearPad() {
  strokes = [];
  currentStroke = null;
  uploadedImage = null;
  uploadedImgObj = null;
  if (ui.sigUploadInput) ui.sigUploadInput.value = "";
  redrawPad();
  updateHandwriteState();
  setStatus(ui.padStatus, "", "muted");
}

function handleUploadSignature(e) {
  const file = e.target.files?.[0];
  if (!file) return;
  if (!["image/png", "image/jpeg"].includes(file.type)) {
    toast("Chỉ chấp nhận ảnh định dạng PNG hoặc JPEG.", "err");
    return;
  }
  if (file.size > 1024 * 1024) {
    toast("Tệp ảnh chữ ký không được vượt quá 1MB.", "err");
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    uploadedImage = reader.result;
    uploadedImgObj = null;
    strokes = [];
    currentStroke = null;
    redrawPad();
    updateHandwriteState();
    setStatus(ui.padStatus, `Đã chọn tệp: ${file.name}`, "ok");
  };
  reader.readAsDataURL(file);
}

function previewHandwriteNode() {
  const wrap = document.createElement("div");
  wrap.className = "sig-preview sig-preview-handwrite";
  if (state.handwriteImage) {
    const img = document.createElement("img");
    img.src = state.handwriteImage;
    img.className = "sig-handwrite-img";
    img.alt = "Chữ ký tay";
    wrap.appendChild(img);
  } else {
    const placeholder = document.createElement("div");
    placeholder.className = "sig-handwrite-placeholder";
    placeholder.textContent = "Chữ ký tay";
    wrap.appendChild(placeholder);
  }
  return wrap;
}

// --------------------------------------------------------------------------
// Agent & Chứng thư số
// --------------------------------------------------------------------------

async function connectAgent() {
  const code = ui.agentCode.value.trim();
  if (!code) return setStatus(ui.agentStatus, "Vui lòng nhập mã ghép cặp gồm 6 chữ số.", "err");

  setStatus(ui.agentStatus, "Đang kết nối ứng dụng Web Signer Agent…", "busy");
  try {
    const data = await api(`/api/agents/${code}/certificates`);
    state.pairingCode = code;
    setStatus(ui.agentStatus, `Đã kết nối thành công với Web Signer Agent (${data.agent}).`, "ok");
    if (ui.agentInstruction) ui.agentInstruction.hidden = true;
    ui.stepAgent.classList.add("done");
    renderCertificates(data.certificates);
  } catch (error) {
    state.pairingCode = null;
    setStatus(ui.agentStatus, "Không thể kết nối. Vui lòng kiểm tra lại mã trên ứng dụng Web Signer Agent.", "err");
    ui.stepAgent.classList.remove("done");
    ui.certList.replaceChildren();
  }
}

async function detectDevice() {
  if (state.pairingCode) return;
  if (state.recipient?.role === "signer" && state.recipient?.method === "handwritten") return;
  let info;
  try {
    info = await api("/api/agents");
  } catch {
    if (window.self !== window.top && ui.iframePairHint) {
      ui.manualPair.open = true;
      ui.iframePairHint.hidden = false;
    }
    return;
  }

  ui.forgetDevice.hidden = !info.device;
  ui.deviceInfo.textContent = info.device ? `Thiết bị: ${info.device.name}` : "";

  if (!info.device) {
    setStatus(
      ui.agentStatus,
      "Chưa kết nối với Web Signer Agent trên máy tính này.",
      "muted",
    );
    if (ui.agentInstruction) ui.agentInstruction.hidden = false;
    ui.manualPair.open = true;
    if (window.self !== window.top && ui.iframePairHint) {
      ui.iframePairHint.hidden = false;
    }
    ui.stepAgent.classList.remove("done");
    return;
  }

  if (ui.iframePairHint) ui.iframePairHint.hidden = true;

  if (!info.online) {
    setStatus(ui.agentStatus, "Web Signer Agent chưa được bật trên máy tính này. Hãy mở ứng dụng để tiếp tục.", "busy");
    if (ui.agentInstruction) ui.agentInstruction.hidden = false;
    ui.stepAgent.classList.remove("done");
    renderCertificates([]);
    return;
  }

  setStatus(ui.agentStatus, `Đã kết nối với Web Signer Agent trên máy tính này (${info.agent}).`, "ok");
  if (ui.agentInstruction) ui.agentInstruction.hidden = true;
  ui.manualPair.open = false;
  ui.stepAgent.classList.add("done");
  renderCertificates(info.certificates);
}

function renderCertificates(certs) {
  const signature = (certs || []).map((c) => c.id).join("|");
  if (signature === state.certSignature) return;
  state.certSignature = signature;
  state.certId = null;
  state.cert = null;
  ui.stepCert.classList.remove("done");
  updateBoxInfo();

  if (!certs || !certs.length) {
    ui.certList.replaceChildren();
    const p = document.createElement("p");
    p.className = "hint";
    p.textContent = "Chưa tìm thấy chứng thư số nào trong USB token. Vui lòng cắm USB token vào máy tính và kiểm tra ứng dụng Web Signer Agent.";
    ui.certList.appendChild(p);
    return;
  }

  ui.certList.replaceChildren(
    ...certs.map((cert) => {
      const div = document.createElement("div");
      div.className = "cert";

      const cn = document.createElement("div");
      cn.className = "cn";
      cn.textContent = cert.subject;

      const meta = document.createElement("div");
      meta.className = "meta";
      const expDate = cert.not_after ? formatDateOnly(cert.not_after) : "";
      meta.textContent = expDate
        ? `${cert.issuer}, hiệu lực đến ${expDate}`
        : cert.issuer;

      div.append(cn, meta);

      div.onclick = () => {
        state.certId = cert.id;
        state.cert = cert;
        ui.stepCert.classList.add("done");
        [...ui.certList.children].forEach((c) =>
          c.classList.toggle("selected", c === div),
        );
        refreshPreview();
        updateBoxInfo();
      };
      return div;
    }),
  );

  if (certs.length === 1) {
    ui.certList.firstChild.click();
  }
}

// --------------------------------------------------------------------------
// Thao tác Ký số, Duyệt & Từ chối
// --------------------------------------------------------------------------

async function sign() {
  if (!state.certId) {
    return setStatus(ui.signStatus, "Vui lòng chọn chứng thư số ở bước 2.", "err");
  }
  if (!state.fixedField && !state.box) {
    return setStatus(ui.signStatus, "Vui lòng chọn vị trí đặt chữ ký trên tài liệu.", "err");
  }

  ui.btnSign.disabled = true;
  ui.btnSign.classList.add("busy");
  setStatus(
    ui.signStatus,
    "Đang gửi yêu cầu tới USB token — vui lòng xác nhận và nhập mã PIN trên máy tính…",
    "busy",
  );

  try {
    const payload = {
      agent_code: state.pairingCode || undefined,
      cert_id: state.certId,
      color: ui.color.value,
      show_border: ui.border.checked,
      check_mark: ui.check.checked,
      use_logo: state.hasLogo,
    };
    if (state.box) {
      payload.page = state.box.page;
      payload.box = state.box.rect;
    }

    const result = await api(`/api/sign/${state.token}/sign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    setStatus(ui.signStatus, "Đã ký số thành công.", "ok");
    toast("Ký số tài liệu thành công.");
    state.box = null;
    await handleActionResult(result);
    postToParent("websigner.signed");
    await runVerify();
  } catch (error) {
    handleError(error, ui.signStatus);
  } finally {
    ui.btnSign.classList.remove("busy");
    updateBoxInfo();
  }
}

async function handwrite() {
  if (isPadEmpty()) {
    return setStatus(ui.signStatus, "Vui lòng vẽ hoặc tải ảnh chữ ký trước khi ký.", "err");
  }
  if (!state.fixedField && !state.box) {
    return setStatus(ui.signStatus, "Vui lòng chọn vị trí đặt chữ ký trên tài liệu.", "err");
  }

  ui.btnHandwrite.disabled = true;
  ui.btnHandwrite.classList.add("busy");
  setStatus(ui.signStatus, "Đang xử lý chữ ký tay…", "busy");

  try {
    const image = uploadedImage || padCanvas.toDataURL("image/png");
    const payload = { image };
    if (state.box) {
      payload.page = state.box.page;
      payload.box = state.box.rect;
    }

    const result = await api(`/api/sign/${state.token}/handwrite`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    setStatus(ui.signStatus, "Đã ký tay thành công.", "ok");
    toast("Đã ký tay tài liệu thành công.");
    state.box = null;
    await handleActionResult(result);
    postToParent("websigner.signed");
    await runVerify();
  } catch (error) {
    handleError(error, ui.signStatus);
  } finally {
    ui.btnHandwrite.classList.remove("busy");
    updateCanSign();
  }
}

async function approve() {
  ui.btnApprove.disabled = true;
  ui.btnApprove.classList.add("busy");
  setStatus(ui.approverStatus, "Đang xử lý duyệt tài liệu…", "busy");

  try {
    const result = await api(`/api/sign/${state.token}/approve`, {
      method: "POST",
    });
    setStatus(ui.approverStatus, "Đã duyệt tài liệu thành công.", "ok");
    toast("Đã duyệt tài liệu.");
    await handleActionResult(result);
    postToParent("websigner.approved");
  } catch (error) {
    handleError(error, ui.approverStatus);
  } finally {
    ui.btnApprove.classList.remove("busy");
  }
}

function openDeclineDialog() {
  ui.declineReason.value = "";
  ui.declineError.hidden = true;
  ui.declineError.textContent = "";
  ui.declineDialog.showModal();
}

function closeDeclineDialog() {
  ui.declineDialog.close();
}

async function handleDeclineSubmit(e) {
  e.preventDefault();
  const reason = ui.declineReason.value.trim();
  if (!reason) {
    ui.declineError.hidden = false;
    ui.declineError.textContent = "Vui lòng nhập lý do từ chối.";
    return;
  }

  ui.btnDeclineConfirm.disabled = true;
  ui.btnDeclineConfirm.classList.add("busy");
  ui.declineError.hidden = true;

  try {
    const result = await api(`/api/sign/${state.token}/decline`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason }),
    });
    closeDeclineDialog();
    toast("Đã từ chối tài liệu.");
    await handleActionResult(result);
    postToParent("websigner.declined");
  } catch (error) {
    ui.declineError.hidden = false;
    ui.declineError.textContent = error.message;
  } finally {
    ui.btnDeclineConfirm.classList.remove("busy");
    ui.btnDeclineConfirm.disabled = false;
  }
}

// --------------------------------------------------------------------------
// Logo / Con dấu
// --------------------------------------------------------------------------

async function refreshLogo() {
  try {
    const res = await api(`/api/sign/${state.token}/logo`);
    state.hasLogo = Boolean(res?.has_logo);
    setStatus(
      ui.logoStatus,
      state.hasLogo ? "Đã có logo, sẽ hiển thị bên trái chữ ký." : "Chưa có ảnh logo.",
      state.hasLogo ? "ok" : "muted",
    );
  } catch {
    state.hasLogo = false;
    setStatus(ui.logoStatus, "", "muted");
  }
  refreshPreview();
}

async function uploadLogo() {
  const file = ui.logoInput.files[0];
  if (!file) return;
  const body = new FormData();
  body.append("file", file);
  try {
    const info = await api(`/api/sign/${state.token}/logo`, {
      method: "POST",
      body,
    });
    state.logoVersion = Date.now();
    setStatus(ui.logoStatus, `Đã tải ảnh ${info.format}.`, "ok");
    toast("Đã cập nhật ảnh logo.");
  } catch (error) {
    setStatus(ui.logoStatus, error.message, "err");
    toast(error.message, "err");
  }
  ui.logoInput.value = "";
  await refreshLogo();
}

// --------------------------------------------------------------------------
// Kiểm tra chữ ký (Verify)
// --------------------------------------------------------------------------

async function runVerify() {
  ui.verifyCard.hidden = false;
  ui.verifyResult.replaceChildren();
  const p = document.createElement("p");
  p.className = "hint";
  p.textContent = "Đang kiểm tra các chữ ký số trong tài liệu…";
  ui.verifyResult.appendChild(p);

  try {
    const reports = await api(`/api/sign/${state.token}/verify`);
    if (!reports || !reports.length) {
      ui.verifyResult.replaceChildren();
      const emptyP = document.createElement("p");
      emptyP.className = "hint";
      emptyP.textContent = "Tài liệu chưa có chữ ký số nào.";
      ui.verifyResult.appendChild(emptyP);
      return;
    }

    ui.verifyResult.replaceChildren(
      ...reports.map((report) => {
        const tone = !report.intact
          ? "invalid"
          : report.trusted
            ? "valid"
            : "warn";
        const div = document.createElement("div");
        div.className = `sig-report ${tone}`;

        const who = document.createElement("div");
        who.className = "who";
        who.textContent = `${tone === "valid" ? "Hợp lệ:" : tone === "warn" ? "Cảnh báo:" : "Không hợp lệ:"} ${report.signer}`;
        div.appendChild(who);

        const lines = [
          report.field_name ? `Ô ký: ${report.field_name}` : null,
          `Nhà cung cấp chứng thư: ${report.issuer}`,
          report.tax_code ? `Mã số thuế: ${report.tax_code}` : null,
          report.signed_at ? `Ký lúc ${formatDateTime(report.signed_at)}` : null,
          report.timestamped
            ? `Dấu thời gian TSA: ${formatDateTime(report.timestamp_at)}${
                report.timestamp_trusted ? "" : " (chưa tin cậy)"
              }`
            : "Không có dấu thời gian TSA",
          report.ltv
            ? "LTV: đã nhúng dữ liệu kiểm tra thu hồi"
            : "LTV: chưa nhúng dữ liệu thu hồi",
          `${report.profile}: ${report.summary}`,
          ...(report.problems || []),
          ...(report.notes || []),
        ].filter(Boolean);

        for (const line of lines) {
          const l = document.createElement("div");
          l.className = "line";
          l.textContent = line;
          div.appendChild(l);
        }
        return div;
      }),
    );
  } catch (error) {
    ui.verifyResult.replaceChildren();
    const errP = document.createElement("p");
    errP.className = "status err";
    errP.textContent = error.message;
    ui.verifyResult.appendChild(errP);
  }
}

// --------------------------------------------------------------------------
// Lắng nghe sự kiện
// --------------------------------------------------------------------------

ui.btnPlace.onclick = () => enablePlacing(!state.placing);
ui.btnClearBox.onclick = () => {
  if (state.fixedField) return;
  state.box = null;
  drawBox();
  updateBoxInfo();
};

ui.btnConnect.onclick = connectAgent;
ui.agentCode.addEventListener("keydown", (e) => {
  if (e.key === "Enter") connectAgent();
});

ui.forgetDevice.onclick = async () => {
  await api("/api/devices/browser", { method: "DELETE" }).catch(() => {});
  state.pairingCode = null;
  state.certSignature = null;
  await detectDevice();
  toast("Đã xoá liên kết máy này trên trình duyệt.");
};

ui.btnSign.onclick = sign;
ui.btnHandwrite.onclick = handwrite;
ui.btnPadClear.onclick = clearPad;
ui.sigUploadInput.onchange = handleUploadSignature;

padCanvas = ui.sigPad;
if (padCanvas) {
  padCtx = padCanvas.getContext("2d");
  padCanvas.addEventListener("pointerdown", onPadPointerDown);
  padCanvas.addEventListener("pointermove", onPadPointerMove);
  padCanvas.addEventListener("pointerup", onPadPointerUp);
  padCanvas.addEventListener("pointercancel", onPadPointerUp);
}
ui.btnApprove.onclick = approve;
ui.btnDeclineApprover.onclick = openDeclineDialog;
ui.btnDeclineSigner.onclick = openDeclineDialog;
ui.btnDeclineCancel.onclick = closeDeclineDialog;
ui.declineForm.onsubmit = handleDeclineSubmit;

ui.btnVerify.onclick = runVerify;
ui.logoInput.onchange = uploadLogo;
ui.btnLogoClear.onclick = async () => {
  await api(`/api/sign/${state.token}/logo`, { method: "DELETE" }).catch(() => {});
  await refreshLogo();
  toast("Đã bỏ ảnh logo.");
};

ui.zoomIn.onclick = () => setScale(state.scale * 1.2);
ui.zoomOut.onclick = () => setScale(state.scale / 1.2);
ui.zoomFit.onclick = fitWidth;

for (const el of [ui.color, ui.border, ui.check]) {
  el.addEventListener("change", refreshPreview);
}

ui.size.addEventListener("change", () => {
  if (state.box && !state.fixedField) {
    const item = state.pages[state.box.page];
    const [w, h] = boxSize();
    state.box.rect = clampRect(item, state.box.rect[0], state.box.rect[1], w, h);
  }
  refreshPreview();
  updateBoxInfo();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && state.placing) enablePlacing(false);
  if (!state.box || state.placing || !state.turn?.can_act) return;
  const step = e.shiftKey ? 10 : 1;
  const delta = {
    ArrowLeft: [-step, 0],
    ArrowRight: [step, 0],
    ArrowUp: [0, step],
    ArrowDown: [0, -step],
  }[e.key];
  if (!delta || e.target.matches("input, select, textarea")) return;
  e.preventDefault();
  const item = state.pages[state.box.page];
  const [w, h] = [state.box.rect[2] - state.box.rect[0], state.box.rect[3] - state.box.rect[1]];
  state.box.rect = clampRect(
    item,
    state.box.rect[0] + delta[0],
    state.box.rect[1] + delta[1],
    w,
    h,
  );
  drawBox();
  updateBoxInfo();
});

window.addEventListener("resize", () => {
  renderPreviewStage();
  resizePadCanvas();
  drawBox();
});

// --------------------------------------------------------------------------
// Khởi tạo
// --------------------------------------------------------------------------

api("/api/config")
  .then((cfg) => {
    state.timestamping = Boolean(cfg.timestamping);
  })
  .catch(() => {});

detectDevice();
setInterval(() => {
  if (!document.hidden) detectDevice();
}, 10000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) detectDevice();
});

openDocument();
