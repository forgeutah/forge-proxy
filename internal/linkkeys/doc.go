// Package linkkeys adds a second gate to the upstreams that ask for it: the
// member must be a human, as decided by a LinkKeys domain
// (https://github.com/catalystcommunity/linkkeys).
//
// Slack still signs members in and roles still gate apps. On top of that, an
// upstream with the "human" option needs a current is_human decision signed
// by the LinkKeys relying-party domain this proxy is an application of. That
// domain decides from its own endorsement graph: its operators name the
// seeds, people vouch for people, and a path from a seed makes a human. The
// proxy never sees the graph. It gets a signed claim good for at most five
// minutes and a ticket that renews it for a day.
//
// A member proves which LinkKeys account is theirs by signing in to it from
// a live Slack session, and confirms the link once. The link is permanent:
// a decision about any other LinkKeys account is never accepted for that
// member, and nothing is ever matched by email or name.
package linkkeys
