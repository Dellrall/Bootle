// Procedural 3D models for the USB guide. 1 unit is about 10 cm. Every model faces +z.
// A machine model returns { group, screen, anchors, setKeys }:
//   anchors.port / power / key: Object3D whose local +x points out of the surface;
//   cams: camera position and target per view, relative to the model;
//   light: the red lights of a ThinkPad, undefined on other machines.
import * as THREE from "./vendor/three/three.min.js";
import { RoundedBoxGeometry } from "./vendor/three/three.min.js";

const mat = (color, roughness = 0.55, metalness = 0.2) => new THREE.MeshStandardMaterial({ color, roughness, metalness });
const DARK = () => mat(0x2b323c, 0.5, 0.45);
const BLACK = () => mat(0x0b0e12, 0.7, 0.1);
const METAL = () => mat(0xaab4c0, 0.32, 0.8);
export const GLOW = () => new THREE.MeshStandardMaterial({ color: 0x1f6feb, emissive: 0x1f6feb, emissiveIntensity: 0.55, roughness: 0.5 });

function add(parent, geo, material, x = 0, y = 0, z = 0) {
  const m = new THREE.Mesh(geo, material);
  m.position.set(x, y, z);
  m.castShadow = m.receiveShadow = true;
  parent.add(m);
  return m;
}
const block = (p, w, h, d, material, x, y, z) => add(p, new THREE.BoxGeometry(w, h, d), material, x, y, z);
const round = (p, w, h, d, material, x, y, z, r = 0.05) =>
  add(p, new RoundedBoxGeometry(w, h, d, 3, Math.min(r, w / 2.01, h / 2.01, d / 2.01)), material, x, y, z);

function anchor(parent, x, y, z, yaw = 0) {
  const a = new THREE.Object3D();
  a.position.set(x, y, z);
  a.rotation.y = yaw;
  parent.add(a);
  return a;
}

function label(parent, str, w, h, color, x, y, z, rot) {
  const cv = document.createElement("canvas");
  cv.width = 512; cv.height = Math.round(512 * h / w);
  const c = cv.getContext("2d");
  let size = cv.height * 0.72;
  c.font = `700 ${size}px system-ui, sans-serif`;
  size *= Math.min(1, 480 / c.measureText(str).width);
  c.font = `700 ${size}px system-ui, sans-serif`;
  c.textAlign = "center"; c.textBaseline = "middle"; c.fillStyle = color;
  c.fillText(str, 256, cv.height / 2);
  const t = new THREE.CanvasTexture(cv);
  t.colorSpace = THREE.SRGBColorSpace;
  t.anisotropy = 8;
  const m = new THREE.Mesh(new THREE.PlaneGeometry(w, h), new THREE.MeshBasicMaterial({ map: t, transparent: true }));
  m.position.set(x, y, z);
  if (rot) m.rotation.set(...rot);
  parent.add(m);
}

// ---------- keyboard ----------
const ROWS = [
  ["Esc", ..."123456789".split("").map((n) => "F" + n), "F10", "F11", "F12", "Del"],
  ["`", ..."1234567890".split(""), "-", "=", ["⌫", 2]],
  [["Tab", 1.5], ..."QWERTYUIOP".split(""), "[", "]", ["\\", 1.5]],
  [["Caps", 1.75], ..."ASDFGHJKL".split(""), ";", "'", ["Enter", 2.25]],
  [["Shift", 2.25], ..."ZXCVBNM".split(""), ",", ".", "/", ["Shift", 2.75]],
  [["Ctrl", 1.25], "Fn", "Win", ["Alt", 1.25], [" ", 5.5], ["Alt ", 1.25], "Ctrl ", ["◄", 0.92], ["▲▼", 0.92], ["►", 0.91]],
];

function keyboard(parent, w, d, y, z, mac) {
  const g = new THREE.Group();
  g.position.set(0, y, z);
  parent.add(g);
  const cv = document.createElement("canvas");
  cv.width = 1536; cv.height = Math.round(1536 * d / w);
  const c = cv.getContext("2d");
  c.textAlign = "center"; c.textBaseline = "middle"; c.fillStyle = "#dbe4ee";
  const plain = mat(0x171c23, 0.75, 0.05), hot = GLOW();
  const keys = new Map();
  const rowD = d / ROWS.length;
  ROWS.forEach((row, r) => {
    const cells = row.map((k) => (Array.isArray(k) ? k : [k, 1]));
    const unit = w / cells.reduce((s, [, u]) => s + u, 0);
    let x = -w / 2;
    for (const [raw, u] of cells) {
      const name = mac ? { Alt: "Option", "Alt ": "option", Win: "⌘", Del: "⏏" }[raw] || raw : raw;
      const kw = u * unit, cx = x + kw / 2, cz = -d / 2 + (r + 0.5) * rowD;
      const mesh = block(g, kw * 0.9, 0.035, rowD * 0.86, plain, cx, 0, cz);
      mesh.castShadow = false;
      if (!keys.has(name)) keys.set(name, mesh);
      const size = Math.min(rowD / d * cv.height * 0.42, kw / w * cv.width * 0.8 / Math.max(1, name.length * 0.55));
      c.font = `600 ${size}px system-ui, sans-serif`;
      c.fillText(name.trim(), (cx / w + 0.5) * cv.width, (cz / d + 0.5) * cv.height);
      x += kw;
    }
  });
  const t = new THREE.CanvasTexture(cv);
  t.colorSpace = THREE.SRGBColorSpace;
  t.anisotropy = 16;
  const caps = new THREE.Mesh(new THREE.PlaneGeometry(w, d), new THREE.MeshBasicMaterial({ map: t, transparent: true }));
  caps.rotation.x = -Math.PI / 2;
  caps.position.y = 0.021;
  g.add(caps);
  const mark = anchor(g, 0, 0.05, 0);
  return {
    mark, keys,
    setKeys(names) {
      for (const [n, m] of keys) m.material = names.includes(n) ? hot : plain;
      const target = keys.get(names[names.length - 1]);
      if (target) mark.position.set(target.position.x, 0.05, target.position.z);
    },
  };
}

// ---------- parts ----------
function screenPanel(parent, w, h, x, y, z) {
  const cv = document.createElement("canvas");
  cv.width = 1024; cv.height = 640;
  const texture = new THREE.CanvasTexture(cv);
  texture.colorSpace = THREE.SRGBColorSpace;
  texture.anisotropy = 16;
  const m = new THREE.Mesh(new THREE.PlaneGeometry(w, h), new THREE.MeshBasicMaterial({ map: texture, toneMapped: false }));
  m.position.set(x, y, z);
  parent.add(m);
  return { ctx: cv.getContext("2d"), texture };
}

// A USB-A socket whose opening faces the anchor's +x.
function usbPort(parent, x, y, z, yaw, hot) {
  const a = anchor(parent, x, y, z, yaw);
  block(a, 0.02, 0.12, 0.25, hot ? GLOW() : METAL(), 0, 0, 0);
  block(a, 0.022, 0.085, 0.205, BLACK(), 0.002, 0, 0);
  block(a, 0.024, 0.025, 0.17, mat(0x2f6fd0), 0.003, 0.02, 0);
  return a;
}

// Plug at local -x, body at local +x, origin where they meet.
export function usbStick() {
  const g = new THREE.Group();
  block(g, 0.22, 0.075, 0.19, METAL(), -0.11, 0, 0);
  round(g, 0.72, 0.13, 0.28, mat(0x1f6feb, 0.4, 0.2), 0.36, 0, 0, 0.05);
  label(g, "BOOTLE", 0.5, 0.15, "#ffffff", 0.34, 0.067, 0, [-Math.PI / 2, 0, Math.PI]);
  add(g, new THREE.SphereGeometry(0.018, 12, 8), new THREE.MeshBasicMaterial({ color: 0x3fb950 }), 0.65, 0.066, 0);
  return g;
}

function monitor(g, x, z, thick, chin, bezel) {
  const sw = 4.6, sh = 2.875, cy = 1.0 + chin + sh / 2;
  round(g, sw + 0.16, sh + 0.16 + chin, thick, bezel, x, cy - chin / 2, z - thick / 2, 0.06);
  const screen = screenPanel(g, sw, sh, x, cy, z + 0.006);
  round(g, 0.5, 1.5, 0.12, bezel, x, 0.8, z - thick - 0.05);
  round(g, 1.7, 0.06, 1.2, bezel, x, 0.03, z - thick / 2, 0.03);
  return { screen, cy };
}

function deskKeyboard(g, x, mac) {
  const k = new THREE.Group();
  k.position.set(x, 0.09, 1.75);
  k.rotation.x = 0.06;
  g.add(k);
  round(k, 4.2, 0.12, 1.42, mac ? METAL() : DARK(), 0, 0, 0);
  const kb = keyboard(k, 4.05, 1.28, 0.07, 0, mac);
  round(g, 0.4, 0.16, 0.66, mac ? METAL() : DARK(), x + 2.55, 0.08, 1.8, 0.08);
  return kb;
}

// The red pointing stick between G, H and B, its three buttons, and a red light on the lid and on the palm rest.
function trackPoint(g, lid, kb) {
  const RED = 0xe2231a;
  const [G, H, B] = ["G", "H", "B"].map((k) => kb.keys.get(k).position);
  add(kb.mark.parent, new THREE.CylinderGeometry(0.036, 0.042, 0.06, 20), mat(RED, 0.8, 0), (G.x + H.x) / 2, 0.035, (G.z + B.z) / 2);
  for (const x of [-0.42, 0, 0.42]) {
    round(g, 0.4, 0.02, 0.1, mat(0x222831), x, 0.225, 0.335, 0.01);
    if (x) block(g, 0.3, 0.004, 0.014, mat(RED), x, 0.236, 0.3);
  }
  const lights = [[g, 1.72, 0.225, 1.08], [lid, -1.05, 1.3, -0.083]].map(([parent, ...at]) =>
    add(parent, new THREE.SphereGeometry(0.022, 14, 10), new THREE.MeshBasicMaterial({ color: 0xff2a1f }), ...at));
  return { set visible(on) { for (const l of lights) l.visible = on; } };
}

// ---------- machines ----------
function laptop(name, mac, thinkpad) {
  const g = new THREE.Group();
  const shell = () => (mac ? mat(0xb9c0c8, 0.35, 0.75) : DARK());
  round(g, 3.6, 0.2, 2.5, shell(), 0, 0.12, 0, 0.07);
  const kb = keyboard(g, 3.25, 1.28, 0.23, -0.38, mac);
  round(g, 1.25, 0.012, 0.7, mac ? mat(0xa4abb3, 0.4, 0.6) : mat(0x222831), 0, 0.222, 0.76, 0.006);
  const lid = new THREE.Group();
  lid.position.set(0, 0.2, -1.2);
  lid.rotation.x = -0.32;
  g.add(lid);
  round(lid, 3.6, 2.42, 0.08, shell(), 0, 1.21, -0.04, 0.04);
  block(lid, 3.5, 2.3, 0.01, BLACK(), 0, 1.22, 0.003);
  const screen = screenPanel(lid, 3.36, 2.1, 0, 1.24, 0.012);
  label(lid, name, 1.8, 0.3, mac ? "#5b626a" : "#aeb9c6", 0, 1.3, -0.084, [0, Math.PI, 0]);
  label(g, name, 0.8, 0.12, mac ? "#5b626a" : "#aeb9c6", 1.25, 0.224, 1.08, [-Math.PI / 2, 0, 0]);
  const power = round(g, 0.2, 0.02, 0.1, mat(0x9aa6b4), 1.5, 0.228, -1.11, 0.01);
  return {
    group: g, screen, setKeys: kb.setKeys, powerMesh: power, light: thinkpad ? trackPoint(g, lid, kb) : undefined,
    anchors: { port: usbPort(g, -1.8, 0.12, -0.35, Math.PI, true), key: kb.mark, power: anchor(g, 1.5, 0.25, -1.11) },
    cams: {
      front: [[-3.6, 3.3, 6.2], [0, 0.95, -0.2]], screen: [[0, 2.2, 3.9], [0, 1.35, -1.4]],
      keys: [[0, 3.7, 3.1], [0, 0.65, -0.6]], power: [[2.9, 2.5, 2.7], [0.8, 0.7, -0.9]], desk: [[-2.9, 2.4, 4.0], [-0.35, 0.95, -0.7]],
    },
  };
}

function tablet(name) {
  const g = new THREE.Group();
  const shell = () => mat(0x8f98a3, 0.4, 0.65);
  round(g, 3.0, 0.06, 2.1, mat(0x3a4654, 0.9, 0), 0, 0.04, 0.85, 0.03);
  keyboard(g, 2.8, 1.2, 0.09, 0.6, false);
  const slab = new THREE.Group();
  slab.position.set(0, 0.05, -0.25);
  slab.rotation.x = -0.38;
  g.add(slab);
  round(slab, 3.1, 2.12, 0.14, shell(), 0, 1.06, -0.07, 0.04);
  block(slab, 3.02, 2.04, 0.01, BLACK(), 0, 1.06, 0.002);
  const screen = screenPanel(slab, 2.8, 1.75, 0, 1.06, 0.011);
  label(slab, name, 1.6, 0.2, "#4b545f", 0, 1.4, -0.143, [0, Math.PI, 0]);
  const leg = round(g, 2.6, 1.3, 0.05, shell(), 0, 0.55, -1.14, 0.02);
  leg.rotation.x = 0.55;
  const power = round(slab, 0.22, 0.04, 0.05, mat(0x5f6873), -1.2, 2.13, -0.055, 0.015);
  const volume = [-0.62, -0.36].map((x) => round(slab, 0.22, 0.05, 0.06, mat(0x5f6873), x, 2.135, -0.055, 0.015));
  const plain = volume[0].material, hot = GLOW();
  const port = usbPort(slab, 1.55, 1.3, -0.07, 0, true);
  port.rotation.x = -Math.PI / 2; // the socket lies along the thin edge
  return {
    group: g, screen, powerMesh: power,
    setKeys(names) { volume[0].material = names.includes("Volume down") ? hot : plain; },
    anchors: { port, key: anchor(slab, -0.62, 2.2, -0.055), power: anchor(slab, -1.2, 2.18, -0.055) },
    cams: {
      front: [[-3.2, 3.0, 5.8], [0, 0.95, 0]], screen: [[0, 2.0, 3.9], [0, 1.0, -0.6]],
      keys: [[-1.4, 3.6, 2.6], [-0.35, 1.45, -0.7]], power: [[-2.2, 3.5, 2.3], [-0.6, 1.6, -0.9]],
    },
  };
}

function motherboard(p, name) {
  // The board stands on the right wall of the case and faces -x.
  const x = 0.82, face = [0, -Math.PI / 2, 0];
  block(p, 0.04, 3.05, 2.5, mat(0x18222d, 0.8), x, 2.75, -0.62);
  block(p, 0.22, 0.95, 0.28, DARK(), x - 0.12, 3.62, -1.66);                    // VRM heatsink, by the rear ports
  add(p, new THREE.CylinderGeometry(0.42, 0.42, 0.42, 40), METAL(), x - 0.25, 3.45, -0.9).rotation.z = Math.PI / 2;
  const fan = add(p, new THREE.CylinderGeometry(0.39, 0.39, 0.06, 40), BLACK(), x - 0.5, 3.45, -0.9);
  fan.rotation.z = Math.PI / 2;
  for (let i = 0; i < 7; i++) {
    const b = block(p, 0.03, 0.34, 0.09, mat(0x59636f), x - 0.54, 3.45, -0.9);
    b.rotation.x = (i / 7) * Math.PI * 2;
    b.translateY(0.19);
  }
  for (let i = 0; i < 4; i++) block(p, 0.32, 1.1, 0.05, i % 2 ? DARK() : mat(0x1f6feb), x - 0.17, 3.45, -0.2 + i * 0.12);
  round(p, 0.5, 0.42, 2.2, mat(0x222a34, 0.45, 0.5), x - 0.3, 2.45, -0.72);     // graphics card
  label(p, "GRAPHICS", 0.8, 0.14, "#8b949e", x - 0.556, 2.45, -0.72, face);
  round(p, 0.12, 0.62, 1.15, METAL(), x - 0.08, 1.75, -0.25);                    // chipset heatsink carries the brand
  label(p, name, 1.0, 0.3, "#10151b", x - 0.146, 1.75, -0.25, face);
}

function tower(name, isBoard) {
  const g = new THREE.Group();
  const deskX = -1.5;
  const { screen } = monitor(g, deskX, -0.5, 0.14, 0, DARK());
  const kb = deskKeyboard(g, deskX, false);
  const pc = new THREE.Group();
  pc.position.set(2.75, 0, -0.35);
  pc.rotation.y = -0.12;
  g.add(pc);
  const steel = DARK();
  block(pc, 0.06, 4.6, 4.3, steel, 0.97, 2.4, 0);
  block(pc, 2.0, 0.06, 4.3, steel, 0, 4.7, 0);
  block(pc, 2.0, 0.06, 4.3, steel, 0, 0.1, 0);
  block(pc, 2.0, 4.6, 0.08, steel, 0, 2.4, 2.14);
  for (const y of [0.9, 1.6, 2.3, 3.0]) block(pc, 1.5, 0.5, 0.02, BLACK(), 0, y, 2.185);
  if (!isBoard) label(pc, name, 1.3, 0.26, "#cfd8e3", 0, 3.75, 2.187);
  // Rear wall, with the opening for the ports of the board.
  block(pc, 2.0, 1.2, 0.06, steel, 0, 0.7, -2.12);
  block(pc, 1.35, 3.4, 0.06, steel, -0.325, 3.0, -2.12);
  block(pc, 0.65, 1.3, 0.06, steel, 0.675, 1.95, -2.12);
  block(pc, 0.65, 0.3, 0.06, steel, 0.675, 4.55, -2.12);
  block(pc, 0.56, 1.78, 0.03, mat(0x6d7783, 0.4, 0.7), 0.67, 3.5, -2.13);       // I/O shield
  add(pc, new THREE.CylinderGeometry(0.42, 0.42, 0.02, 40), BLACK(), -0.35, 3.6, -2.155).rotation.x = Math.PI / 2;
  block(pc, 1.5, 0.75, 0.02, BLACK(), -0.05, 0.7, -2.155);                       // power supply
  for (let i = 0; i < 4; i++) block(pc, 1.1, 0.12, 0.02, METAL(), -0.2, 1.65 + i * 0.24, -2.155);
  const yaw = Math.PI / 2;                                                       // +x of the anchor -> -z, out of the back
  let port;
  [4.05, 3.85, 3.5, 3.3].forEach((y, r) => [0.55, 0.82].forEach((x, i) => {
    const hot = r === 2 && i === 0;
    const a = usbPort(pc, x, y, -2.15, yaw, hot);
    if (hot) port = a;
  }));
  block(pc, 0.26, 0.24, 0.02, BLACK(), 0.68, 3.02, -2.15);                       // network
  [0, 1, 2].forEach((i) => add(pc, new THREE.CylinderGeometry(0.05, 0.05, 0.02, 20), mat([0x3fb950, 0x58a6ff, 0xf0719b][i]), 0.53 + i * 0.14, 2.76, -2.15).rotation.x = Math.PI / 2);
  label(pc, "USB", 0.3, 0.12, "#e6edf3", 0.68, 3.675, -2.152, [0, Math.PI, 0]);
  motherboard(pc, name);
  block(pc, 1.7, 0.85, 1.7, BLACK(), 0.05, 0.6, -1.1);
  const glass = block(pc, 0.03, 4.5, 4.2, new THREE.MeshStandardMaterial({ color: 0x9fc3e6, transparent: true, opacity: 0.1, roughness: 0.05 }), -0.98, 2.4, 0);
  glass.castShadow = false;
  const power = add(pc, new THREE.CylinderGeometry(0.11, 0.11, 0.05, 32), METAL(), 0.65, 4.75, 1.7);
  return {
    group: g, screen, setKeys: kb.setKeys, powerMesh: power,
    anchors: { port, key: kb.mark, power: anchor(pc, 0.65, 4.8, 1.7) },
    cams: {
      front: [[-5.4, 5.0, 8.6], [0.7, 1.9, -0.2]], screen: [[deskX, 2.7, 4.6], [deskX, 2.3, -0.5]],
      keys: [[deskX, 4.4, 5.2], [deskX, 1.5, 0.2]], power: [[-0.6, 6.4, 6.4], [1.9, 3.2, 0.2]],
    },
  };
}

function mini(name) {
  const g = new THREE.Group();
  const { screen } = monitor(g, -0.5, -0.5, 0.14, 0, DARK());
  const kb = deskKeyboard(g, -0.5, false);
  const pc = new THREE.Group();
  pc.position.set(2.9, 0, 0);
  g.add(pc);
  round(pc, 1.3, 0.58, 1.3, DARK(), 0, 0.31, 0, 0.08);
  label(pc, name, 0.9, 0.16, "#cfd8e3", 0, 0.605, 0.1, [-Math.PI / 2, 0, 0]);
  const power = add(pc, new THREE.CylinderGeometry(0.08, 0.08, 0.02, 28), METAL(), 0.45, 0.31, 0.655);
  power.rotation.x = Math.PI / 2;
  usbPort(pc, 0.02, 0.31, 0.655, -Math.PI / 2, false);
  return {
    group: g, screen, setKeys: kb.setKeys, powerMesh: power,
    anchors: { port: usbPort(pc, -0.35, 0.31, 0.655, -Math.PI / 2, true), key: kb.mark, power: anchor(pc, 0.45, 0.31, 0.68, -Math.PI / 2) },
    cams: {
      front: [[-3.4, 4.0, 7.6], [0.5, 1.5, 0]], screen: [[-0.5, 2.7, 4.6], [-0.5, 2.3, -0.5]],
      keys: [[-0.5, 4.4, 5.2], [-0.5, 1.5, 0.2]], power: [[3.9, 2.2, 4.2], [2.4, 0.6, 0.2]],
    },
  };
}

function aio(name, mac) {
  const g = new THREE.Group();
  const body = mac ? METAL() : DARK();
  const { screen, cy } = monitor(g, 0, -0.3, 0.24, 0.42, body);
  label(g, name, 1.5, 0.2, mac ? "#4b545f" : "#cfd8e3", 0, cy - 2.875 / 2 - 0.24, -0.292);
  const kb = deskKeyboard(g, 0, mac);
  const back = -0.55;
  usbPort(g, -1.75, 1.6, back, Math.PI / 2, false);
  const power = add(g, new THREE.CylinderGeometry(0.1, 0.1, 0.04, 28), mat(0x9aa6b4), 1.9, 1.35, back);
  power.rotation.x = Math.PI / 2;
  return {
    group: g, screen, setKeys: kb.setKeys, powerMesh: power,
    anchors: { port: usbPort(g, -1.4, 1.6, back, Math.PI / 2, true), key: kb.mark, power: anchor(g, 1.9, 1.35, back - 0.04, Math.PI / 2) },
    cams: {
      front: [[-4.2, 4.0, 7.4], [0, 1.6, 0]], screen: [[0, 2.9, 4.8], [0, 2.6, -0.3]],
      keys: [[0, 5.0, 6.4], [0, 1.35, 0.4]], power: [[4.0, 2.6, -4.2], [1.2, 1.5, -0.4]],
    },
  };
}

export function buildMachine(m) {
  const name = m.generic ? (m.form === "aio" ? "ALL-IN-ONE" : m.group === "board" ? "MOTHERBOARD" : "PC") : m.name.split(/[,/(]| and | (?=IdeaPad)/)[0].trim();
  switch (m.form) {
    case "laptop": return laptop(name, false, m.id === "thinkpad");
    case "macbook": return laptop("MacBook", true);
    case "tablet": return tablet("Surface");
    case "tower": return tower(name, m.group === "board");
    case "mini": return mini("NUC");
    case "aio": return aio(name, m.keys[0] === "Option");
    default: throw new Error("unknown form " + m.form);
  }
}
export const buildTrusted = () => laptop("TRUSTED PC", false);

export function dispose(group) {
  group.traverse((o) => {
    o.geometry?.dispose();
    for (const x of [o.material].flat()) { x?.map?.dispose(); x?.dispose(); }
  });
}
