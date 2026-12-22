const params = new URLSearchParams(window.location.search);
document.getElementById("title").textContent = params.get("title");
document.getElementById("menu").innerHTML = "<b>Menu</b>";
const colour = Math.random() > 0.5 ? "red" : "blue";
