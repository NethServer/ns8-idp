// Patch the compiled Login V2 server chunks for LDAP IdPs, until
// https://github.com/zitadel/zitadel/issues/12210 is fixed upstream.
//
// 1. idpTypeToIdentityProviderType() has no case for IDP_TYPE_LDAP: add
//    it after the JWT case.
// 2. The login name step (lib/actions/loginname.ts) starts an IdP flow
//    with success and failure URLs for the single IdP of the user or of
//    the organization. An LDAP IdP has no external page: like the IdP
//    buttons (lib/actions/idp.ts), redirect to the LDAP form instead.
//
// Every patch must match at least once, or the build fails.

const fs = require("fs");
const path = require("path");

const root = process.argv[2] || "/app/apps/login/.next";
const ident = "[A-Za-z_$][\\w$]*";

const patches = [
  {
    name: "IDP_TYPE_LDAP case",
    re: new RegExp(`case (${ident})\\.(${ident})\\.IDP_TYPE_JWT:return (${ident})\\.(${ident})\\.JWT;`, "g"),
    replace: (m, a, b, c, d) => `${m}case ${a}.${b}.IDP_TYPE_LDAP:return ${c}.${d}.LDAP;`,
  },
  {
    // await addIdpFlowProof(params);let base="/ui/v2/login",resp=await
    // startIdentityProviderFlow({serviceConfig:x,idpId:ID,urls:{successUrl:
    // `${...}/idp/${provider}/process?`...
    name: "LDAP form redirect in the login name step",
    re: new RegExp(
      `(await \\(0,${ident}\\.${ident}\\)\\((${ident})\\);)(let ${ident}="/ui/v2/login",${ident}=await \\(0,${ident}\\.${ident}\\)` +
      `\\(\\{serviceConfig:${ident},idpId:([\\w$.\\[\\]]+),urls:\\{successUrl:\`[^\`]*?/idp/\\$\\{(${ident})\\}/process\\?)`,
      "g"),
    // The statement before ends a comma expression: insert after it
    replace: (m, proof, params, rest, idpId, provider) =>
      `${proof}if("ldap"===${provider})return ${params}.set("idpId",${idpId}),{redirect:"/idp/ldap?"+${params}};${rest}`,
  },
];

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    return e.isDirectory() ? walk(p) : e.name.endsWith(".js") ? [p] : [];
  });
}

const counts = Object.fromEntries(patches.map((p) => [p.name, 0]));
for (const file of walk(root)) {
  let text = fs.readFileSync(file, "utf8");
  let changed = false;
  for (const p of patches) {
    text = text.replace(p.re, (...args) => {
      counts[p.name]++;
      changed = true;
      return p.replace(...args);
    });
  }
  if (changed) {
    fs.writeFileSync(file, text);
    // A patched chunk that does not parse breaks the login at run time:
    // fail the build instead
    require("child_process").execFileSync(process.execPath, ["--check", file], { stdio: "inherit" });
    console.log(`patched ${path.relative(root, file)}`);
  }
}
for (const [name, n] of Object.entries(counts)) {
  console.log(`${name}: ${n}`);
  if (n === 0) {
    console.error(`patch not applied: ${name}`);
    process.exit(1);
  }
}
