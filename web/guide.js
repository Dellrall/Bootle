// USB guide page: the visitor's choice (machine, step, writing tool) lives in the address, #machine/step/tool.
import { GROUPS, MACHINES, STEPS, TOOLS } from "./guide-data.js";

const $ = (id) => document.getElementById(id);
const byId = (items, id) => items.find((x) => x.id === id) || items[0];
const narrow = matchMedia("(max-width: 1000px)");

let state, group, stage = null;

function readAddress() {
  const [m, s, t] = location.hash.slice(1).split("/");
  state = { machine: byId(MACHINES, m), step: byId(STEPS, s), tool: byId(TOOLS, t) };
}

function set(change) {
  Object.assign(state, change);
  history.replaceState(null, "", `#${state.machine.id}/${state.step.id}/${state.tool.id}`);
  render();
}

function button(cls, text, pressed, onclick) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = cls;
  b.textContent = text;
  if (pressed !== null) b.setAttribute("aria-pressed", pressed);
  b.onclick = onclick;
  return b;
}

// Rebuilding a list drops the focus of the button that was pressed; put it back on the same position.
function fill(box, items) {
  const i = [...box.children].findIndex((e) => e.contains(document.activeElement));
  box.replaceChildren(...items);
  if (i >= 0 && box.children[i]) (box.children[i].querySelector("button") || box.children[i]).focus();
}

function renderPicker() {
  const q = $("search").value.trim().toLowerCase();
  // A search looks through every group.
  const found = MACHINES.filter((m) => (q ? `${m.name} ${m.sub}`.toLowerCase().includes(q) : m.group === group));
  fill($("groups"), GROUPS.map((g) => button("chip", g.name, !q && g.id === group, () => {
    group = g.id;
    $("search").value = "";
    renderPicker();
  })));
  fill($("machines"), found.map((m) => {
    const b = button("machine", m.name, m === state.machine, () => {
      if (narrow.matches) $("picker").open = false;
      set({ machine: m });
    });
    const sub = document.createElement("small");
    sub.textContent = q ? `${byId(GROUPS, m.group).name}: ${m.sub}` : m.sub;
    b.append(sub);
    return b;
  }));
  if (!found.length) $("machines").textContent = "No match. Pick “Other” in one of the groups above: the steps are the same.";
}

function markText(mark, m) {
  return { port: "USB port", power: "Power button", usb: "Take the stick out", key: `${m.keys[0] === "Option" || m.form === "tablet" ? "Hold" : "Tap"} ${m.keys.join(", then ")}` }[mark];
}

function render() {
  const { machine: m, step, tool } = state;
  const n = STEPS.indexOf(step);
  $("machine-name").textContent = m.name;
  renderPicker();
  $("step-count").textContent = `${step.part}: step ${n + 1} of ${STEPS.length}`;
  if ($("step-title").textContent !== step.title) $("step-title").textContent = step.title;
  fill($("tools"), step.tools ? TOOLS.map((t) => button("chip", t.name, t === tool, () => set({ tool: t }))) : []);
  $("step-body").innerHTML = step.body(m, tool.id);
  fill($("dots"), STEPS.map((s, i) => {
    const b = button(`dot${i < n ? " done" : ""}`, i + 1, null, () => go(i));
    b.title = s.title;
    b.setAttribute("aria-label", `Step ${i + 1}: ${s.title}`);
    if (i === n) b.setAttribute("aria-current", "step");
    const li = document.createElement("li");
    li.append(b);
    return li;
  }));
  $("prev").disabled = n === 0;
  $("next").disabled = n === STEPS.length - 1;

  const view = step.view(m, tool.id);
  $("scene").setAttribute("aria-label", `3D picture for ${m.name}: ${step.title}`);
  stage?.show(m, { ...view, markText: view.mark && markText(view.mark, m) });
}

function go(i) {
  if (!STEPS[i] || STEPS[i] === state.step) return;
  document.querySelector(".step").scrollTop = 0;
  set({ step: STEPS[i] });
}
const move = (d) => go(STEPS.indexOf(state.step) + d);

$("prev").onclick = () => move(-1);
$("next").onclick = () => move(1);
$("search").oninput = renderPicker;
$("reset").onclick = () => stage?.reset();
addEventListener("keydown", (e) => {
  if (e.altKey || e.ctrlKey || e.metaKey || e.target.closest("input, pre")) return;
  if (e.key === "ArrowRight") move(1);
  if (e.key === "ArrowLeft") move(-1);
});
addEventListener("hashchange", () => { readAddress(); group = state.machine.group; render(); });
const fold = () => { $("picker").open = !narrow.matches; };
narrow.addEventListener("change", fold);
fold();

readAddress();
group = state.machine.group;
render();

// The text works first; the 3D view follows when it has loaded, or not at all.
try {
  const { createStage } = await import("./guide-scene.js");
  stage = createStage($("scene"), $("marker"));
  render();
} catch (err) {
  console.warn("3D view unavailable:", err);
  $("scene").hidden = $("reset").hidden = document.querySelector(".stage-hint").hidden = true;
  $("no-3d").hidden = false;
}
