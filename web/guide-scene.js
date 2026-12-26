// The 3D stage of the USB guide. show(machine, view) sets everything the stage displays; nothing else changes it
// except the visitor turning the camera. Draws only when something moved.
import * as THREE from "./vendor/three/three.min.js";
import { OrbitControls } from "./vendor/three/three.min.js";
import { RoomEnvironment } from "./vendor/three/three.min.js";
import { buildMachine, buildTrusted, usbStick, dispose, GLOW } from "./guide-models.js";
import { SCREENS } from "./guide-screens.js";

const MOVE_MS = 900;
const HOT = GLOW();
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
const vec = (a) => new THREE.Vector3(...a);

// Throws when the browser has no WebGL.
export function createStage(canvas, marker) {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
  renderer.shadowMap.enabled = true;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;

  const scene = new THREE.Scene();
  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environmentIntensity = 0.55;
  const sun = new THREE.DirectionalLight(0xffffff, 2.2);
  sun.position.set(-5, 11, 7);
  sun.castShadow = true;
  sun.shadow.mapSize.set(2048, 2048);
  sun.shadow.bias = -0.0005;
  sun.shadow.normalBias = 0.02;
  Object.assign(sun.shadow.camera, { left: -11, right: 11, top: 11, bottom: -11 });
  const back = new THREE.DirectionalLight(0xa9c8ff, 1.3);
  back.position.set(4, 6, -9);
  const floor = new THREE.Mesh(new THREE.CircleGeometry(16, 64), new THREE.ShadowMaterial({ opacity: 0.45 }));
  floor.rotation.x = -Math.PI / 2;
  floor.receiveShadow = true;
  const grid = new THREE.GridHelper(32, 32, 0x2b3a4d, 0x1b2532);
  grid.position.y = -0.01;
  scene.add(sun, back, floor, grid);

  const camera = new THREE.PerspectiveCamera(38, 1, 0.05, 80);
  const controls = new OrbitControls(camera, canvas);
  controls.enablePan = false;
  controls.minDistance = 0.8;
  controls.maxDistance = 22;
  controls.maxPolarAngle = Math.PI / 2 - 0.03;

  const trusted = buildTrusted();
  const stick = usbStick();
  scene.add(trusted.group, stick);
  let suspect = null, machine = null, view = null, markAt = null, home = null, move = null, queued = false, blinking = 0;

  const imgs = {};
  for (const name of ["gui", "tui"]) {
    const img = new Image();
    img.onload = () => { imgs[name] = img; if (view) paint(); };
    img.src = `assets/bootle-${name}.png`;
  }

  function draw(now) {
    queued = false;
    if (move) {
      const t = Math.min(1, (now - move.start) / MOVE_MS), k = t * t * (3 - 2 * t);
      camera.position.lerpVectors(move.from.pos, home.pos, k);
      controls.target.lerpVectors(move.from.target, home.target, k);
      stick.position.lerpVectors(move.from.stick, home.stick, k);
      stick.quaternion.slerpQuaternions(move.from.turn, home.turn, k);
      if (t === 1) move = null; else invalidate();
      controls.update();
    }
    renderer.render(scene, camera);
    marker.hidden = !markAt;
    if (markAt) {
      const p = markAt.getWorldPosition(new THREE.Vector3()).project(camera);
      marker.style.transform = `translate(${(p.x + 1) / 2 * canvas.clientWidth}px, ${(1 - p.y) / 2 * canvas.clientHeight}px)`;
    }
  }
  function invalidate() {
    if (!queued) { queued = true; requestAnimationFrame(draw); }
  }

  function paint() {
    for (const [model, name] of [[trusted, view.trustedScreen], [suspect, view.screen]]) {
      if (!name) continue;
      SCREENS[name](model.screen.ctx, machine, imgs);
      model.screen.texture.needsUpdate = true;
    }
    invalidate();
  }

  // Where the camera and the stick belong for the current view.
  function layout() {
    const both = view.who === "both";
    const model = view.who === "trusted" ? trusted : suspect;
    trusted.group.position.x = both ? -4.6 : 0;
    suspect.group.position.x = 0;
    let right = 0;
    if (both) {
      const size = new THREE.Box3().setFromObject(suspect.group);
      suspect.group.position.x = -size.min.x - 1;
      right = size.max.x - size.min.x - 1;
    }
    scene.updateMatrixWorld(true);

    const port = model.anchors.port.getWorldPosition(new THREE.Vector3());
    const turn = model.anchors.port.getWorldQuaternion(new THREE.Quaternion());
    const out = new THREE.Vector3(1, 0, 0).applyQuaternion(turn);
    let at = port.clone().addScaledVector(out, view.usb === "in" ? 0.02 : 0.75);
    if (both) { at = new THREE.Vector3(-1.9, 1.3, 2.6); turn.setFromEuler(new THREE.Euler(-0.25, Math.PI - 0.5, 0)); }

    let pos, target;
    if (both) {
      const left = -6.5, middle = (left + right) / 2;
      const away = (right - left) / 2 / Math.tan(camera.fov * Math.PI / 360) / camera.aspect + 2.5;
      return { pos: vec([middle, 1.3 + away * 0.3, away]), target: vec([middle, 1.3, 0]), stick: at, turn };
    }
    // A stick being pulled out of the back is only visible from behind.
    if (view.cam === "port" || (view.mark === "usb" && out.z < -0.5)) {
      const side = new THREE.Vector3(-out.z, 0, out.x);
      target = port.clone().addScaledVector(out, 0.35);
      pos = port.clone().addScaledVector(out, 2.6).addScaledVector(side, -1.7).add(vec([0, 1.3, 0]));
    } else [pos, target] = model.cams[view.cam].map(vec);
    // The cameras are framed for a landscape stage; step back when it is narrower.
    pos.sub(target).multiplyScalar(Math.max(1, 1.35 / camera.aspect)).add(target);
    return { pos, target, stick: at, turn };
  }

  function go(animate) {
    if (!view) return;
    home = layout();
    move = { start: performance.now(), from: { pos: camera.position.clone(), target: controls.target.clone(), stick: stick.position.clone(), turn: stick.quaternion.clone() } };
    if (!animate || reduced.matches) move.start = -Infinity;
    invalidate();
  }

  // Five blinks per step, then a steady light: endless blinking distracts from the text.
  function blink(light, on) {
    clearInterval(blinking);
    if (!light) return;
    light.visible = on;
    if (!on || reduced.matches) return;
    let n = 0;
    blinking = setInterval(() => {
      light.visible = n % 2 === 1;
      if (++n === 10) clearInterval(blinking);
      invalidate();
    }, 500);
  }

  function show(m, v) {
    const jump = !view || m !== machine || v.who !== view.who;
    if (m !== machine) {
      if (suspect) { scene.remove(suspect.group); dispose(suspect.group); }
      suspect = buildMachine(m);
      suspect.powerPlain = suspect.powerMesh.material;
      scene.add(suspect.group);
      machine = m;
    }
    view = v;
    trusted.group.visible = v.who !== "suspect";
    suspect.group.visible = v.who !== "trusted";
    stick.visible = v.who !== "suspect" || v.usb !== "air";
    suspect.setKeys(v.mark === "key" ? m.keys : []);
    suspect.powerMesh.material = v.mark === "power" ? HOT : suspect.powerPlain;
    markAt = v.mark === "usb" ? stick : v.mark ? suspect.anchors[v.mark] : null;
    marker.firstElementChild.textContent = v.markText || "";
    blink(suspect.light, v.screen !== "off");
    paint();
    go(!jump);
    if (jump && !reduced.matches && v.usb === "in" && v.cam === "port") {
      // Start with the stick outside the port, so the visitor sees it go in.
      move = { start: performance.now(), from: { ...home, stick: home.stick.clone().add(new THREE.Vector3(0.9, 0, 0).applyQuaternion(home.turn)) } };
    }
  }

  controls.addEventListener("start", () => {
    if (move) { move = null; stick.position.copy(home.stick); stick.quaternion.copy(home.turn); }
  });
  controls.addEventListener("change", invalidate);
  new ResizeObserver(() => {
    const { clientWidth: w, clientHeight: h } = canvas;
    if (!w || !h) return;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    go(false);
  }).observe(canvas);

  return { show, reset: () => go(true) };
}
