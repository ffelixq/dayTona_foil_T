// Which downloads SafeRun can check. Anything else is let through and marked "not checked".
export const CHECKABLE = [
  /^https:\/\/(www\.)?github\.com\/[^/]+\/[^/]+\/(archive\/.+\.(zip|tar\.gz)|zipball\/.+|tarball\/.+)$/,
  /^https:\/\/codeload\.github\.com\/[^/]+\/[^/]+\/(zip|tar\.gz|legacy\.zip|legacy\.tar\.gz)\/.+$/,
  /^https:\/\/registry\.npmjs\.org\/.+\/-\/[^/]+\.tgz$/,
  /^https:\/\/files\.pythonhosted\.org\/packages\/.+\.(whl|tar\.gz|zip)$/,
  /^https?:\/\/[^/]+\/downloads\/demo\/[a-z0-9-]+\.zip$/,
];
export const DEFAULT_SERVER = "https://daytonafoilt-production.up.railway.app";   // the public SafeRun; set http://localhost:8000 in settings for your own
export const checkable = (url) => CHECKABLE.some((rule) => rule.test(url || ""));
