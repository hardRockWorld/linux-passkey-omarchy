(function () {
  var buttons = document.querySelectorAll(".copy-btn");

  function selectCode(code) {
    var range = document.createRange();
    range.selectNodeContents(code);
    var selection = window.getSelection();
    if (!selection) return false;
    selection.removeAllRanges();
    selection.addRange(range);
    return true;
  }

  buttons.forEach(function (button) {
    button.addEventListener("click", function () {
      var block = button.closest(".code-block");
      var code = block ? block.querySelector("code") : null;
      if (!code) return;

      var text = code.textContent;
      var reset = function () {
        button.textContent = "Copy";
        button.classList.remove("copied");
      };

      var copied = function () {
        button.textContent = "Copied";
        button.classList.add("copied");
        window.setTimeout(reset, 1800);
      };

      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(copied).catch(function () {
          if (selectCode(code)) {
            button.textContent = "Selected";
            window.setTimeout(reset, 1800);
          }
        });
      } else if (selectCode(code)) {
        button.textContent = "Selected";
        window.setTimeout(reset, 1800);
      }
    });
  });
})();
