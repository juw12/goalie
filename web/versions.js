// Version history: shows web/versions.json (the one list of releases) in a dialog.
// Text goes in with textContent only; nothing from the file is parsed as HTML.

(function () {
  const dialog = document.getElementById("versions-dialog");
  const list = document.getElementById("versions-list");
  const openButton = document.getElementById("versions-open");
  const closeButton = document.getElementById("versions-close");
  if (!dialog || !list || !openButton || !closeButton) {
    return;
  }
  const REPO_URL = "https://github.com/juw12/hexbane";
  let loaded = false;

  function element(tag, className, text) {
    const node = document.createElement(tag);
    node.className = className;
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }

  function releaseNode(release, isRunning) {
    const item = element("details", "version");
    item.open = isRunning;
    const summary = element("summary", "version-summary");
    summary.append(
      element("span", "version-number", "v" + release.version),
      element("span", "version-date", release.date),
      element("span", "version-title", release.title)
    );
    const count = release.changes.length;
    summary.append(
      isRunning
        ? element("span", "version-now", "this version")
        : element("span", "version-count", count + (count === 1 ? " change" : " changes"))
    );
    item.append(summary);

    const changes = element("ul", "version-changes");
    release.changes.forEach((change) => changes.append(element("li", "", change)));
    item.append(changes);
    if (release.pr) {
      const link = element("a", "version-pr", "Pull request #" + release.pr);
      link.href = REPO_URL + "/pull/" + release.pr;
      link.rel = "noopener";
      item.append(link);
    }
    return item;
  }

  function render(data) {
    list.replaceChildren();
    data.releases.forEach((release, index) => list.append(releaseNode(release, index === 0)));
    if (data.note) {
      list.append(element("p", "version-note", data.note));
    }
  }

  openButton.addEventListener("click", () => {
    dialog.showModal();
    if (loaded) {
      return;
    }
    list.textContent = "Loading the version list.";
    fetch("versions.json")
      .then((response) => {
        if (!response.ok) {
          throw new Error("versions.json: " + response.status);
        }
        return response.json();
      })
      .then((data) => {
        render(data);
        loaded = true;
      })
      .catch(() => {
        list.textContent = "Could not load the version list. The same list is in CHANGELOG.md in the repository.";
      });
  });
  closeButton.addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) {
      dialog.close();
    }
  });
})();
