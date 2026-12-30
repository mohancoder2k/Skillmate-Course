const box = document.getElementById("quiz");
const api = "/api/units/" + box.dataset.unit;

function add(tag, text, parent = box) {
    const el = document.createElement(tag);
    el.textContent = text;
    parent.appendChild(el);
    return el;
}

async function call(path, body) {
    try {
        const options = body && { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
        const data = await (await fetch(api + path, options)).json();
        if (data.error) throw new Error(data.error);
        show(data);
    } catch (e) {
        box.replaceChildren();
        add("p", e.message);
        add("button", "Reload question").onclick = () => call("/current");
    }
}

function show(s) {
    box.replaceChildren();
    if (!s.started) {
        add("button", "Start Quiz").onclick = () => call("/start", {});
    } else if (s.finished) {
        add("h2", "Score: " + s.score + "/" + s.total);
        add("p", s.passed ? "Unit cleared." : "You need at least 13 correct. Watch the video and try again.");
        add("button", s.passed ? "Continue" : "Retake Quiz").onclick =
            () => s.passed ? location.assign(box.dataset.next) : call("/start", {});
    } else {
        const card = add("div", "");
        card.className = "question-box";
        add("p", s.questionNo + " / " + s.total, card);
        add("h3", s.question, card);
        const next = add("button", s.questionNo === s.total ? "Submit" : "Next");
        next.disabled = true;
        let choice;
        s.options.forEach((text, i) => {
            const label = add("label", "", card);
            label.className = "option";
            const radio = add("input", "", label);
            radio.type = "radio";
            radio.name = "choice";
            radio.onchange = () => { choice = "ABCD"[i]; next.disabled = false; };
            label.append(text);
        });
        next.onclick = () => { next.disabled = true; call("/answer", { questionNo: s.questionNo, choice }); };
    }
}

call("/current");
