const welcomeMessage = document.getElementById("welcome-message");
if (welcomeMessage) {
  let message = "";
  try {
    message = decodeURIComponent(window.location.hash.substring(1)).slice(0, 50);
  } catch {
    // If the message is malformed it shows nothing
  }
  welcomeMessage.textContent = message;
}

document.querySelectorAll(".complete-form input[type='checkbox']").forEach((checkbox) => {
  checkbox.addEventListener("change", () => checkbox.form.requestSubmit());
});

document.querySelectorAll(".delete-form").forEach((form) => {
  form.addEventListener("submit", (event) => {
    if (!window.confirm("Delete this task?")) {
      event.preventDefault();
    }
  });
});
