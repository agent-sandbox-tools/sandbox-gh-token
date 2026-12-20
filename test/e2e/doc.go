// Package e2e runs sandbox-gh-token end to end: the binary built with
// -tags testhooks, fake sbx, ghtkn and op, and a fake GitHub over TLS. The
// binary reads every override from its hooks file, so the helper
// that fake sbx starts with an empty environment uses the same fakes.
//
// Safety rules: no real sbx, op, ghtkn or GitHub is ever
// reached. Every run goes through sandbox-exec with a profile that kills
// (SIGKILL) the process making a refused access:
//   - executing anything but this run's binary (in the temporary home), this
//     run's fakes and /bin/sleep, /usr/bin/true and /bin/ls;
//   - a TCP or UDP connection to anything but this machine (localhost);
//   - a unix-socket connection under the real home outside the temporary
//     home (unix sockets elsewhere, such as the system's, stay allowed; the
//     ghtkn agent's socket lives in the temporary home);
//   - reading, writing or executing anything of the real home outside the
//     temporary home, except reading ~/.CFUserTextEncoding (CoreFoundation
//     reads it at process start) and the metadata of the folders from
//     $SGT_E2E_ROOT up to the home (path resolution, S-6 checks).
//
// Each Env proves these kills live before its first run (selfCheck), and the
// hooks file is checked before every run (guard). The temporary home is
// created inside $SGT_E2E_ROOT (a folder the developer creates; nothing is
// created directly in the home) and removed on every exit path the process
// sees; the harness removes only what this process created (removeHome).
package e2e
