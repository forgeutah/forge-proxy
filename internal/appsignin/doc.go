// Package appsignin signs a member in to an app that is not a browser: a
// desktop or phone app that shows Forge sites in a window of its own.
//
// Such an app cannot run the Slack sign-in itself. Slack and Google refuse
// to sign anyone in from an embedded web view, and a member's passwords
// and passkeys are in their browser, not in the app. So the app sends the
// member to their browser, and the browser hands the result back:
//
//  1. The app makes a random verifier and opens the browser at
//     GET /auth/app/start with the verifier's SHA-256 (code_challenge), its
//     own redirect_uri (forgebbs://signed-in) and a random state.
//  2. The member signs in there as on any Forge site, if they are not
//     signed in already, and confirms that the app may sign in as them.
//  3. The browser is sent to redirect_uri?code=…&state=…, which the
//     operating system delivers to the app.
//  4. The app posts the code and the verifier to POST /auth/app/token and
//     gets a session of its own.
//
// This is the authorization code flow with PKCE that RFC 8252 describes for
// native apps, cut down to what one proxy with one kind of session needs.
// What each piece is for:
//
//   - redirect_uri must be one the operator listed (APP_SIGNIN_CLIENTS). A
//     code is never sent anywhere else.
//   - The code is useless without the verifier, which never leaves the app.
//     Another program that claims the same redirect_uri and catches the
//     code cannot spend it.
//   - The member confirms, with a button, each time. A program on their
//     computer could otherwise run the whole flow itself, silently, off
//     the session already in their browser.
//   - The code is spent once and lasts two minutes.
//   - The app gets a new session, not the browser's. Signing out of one
//     leaves the other alone.
package appsignin
