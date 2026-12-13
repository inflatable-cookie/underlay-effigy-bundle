// Local dev secret generation: the `[secrets.vault].generate` hook and the
// `secrets:generate-dev` task share this script. It stores each generated key
// that is missing; existing values stay, unless `--force` rotates everything.
//
// The JWT halves always rotate together from one `random::jwt_env_keys()`
// call so they stay a matched pair. A vault holding exactly one half refuses
// without `--force`: generating the other half alone would leave a mismatched
// pair. Restore the matching half, or rerun with `--force` to rotate both.
//
// After storing its keys, the script runs the `secrets:generate-extra` task
// with its own arguments, so `--force` reaches the consumer's extra generator
// too. The task is a no-op unless `secrets.generate_extra` names a script.
let force = args.contains("--force");
let generated = #{};

let has_private = secrets::has("auth_jwt_private_key");
let has_public = secrets::has("auth_jwt_public_key");
if has_private != has_public {
    if !force {
        if has_private {
            throw "auth_jwt_public_key is missing while auth_jwt_private_key exists (mismatched JWT pair): restore the matching public key, or rerun with --force to rotate both halves";
        } else {
            throw "auth_jwt_private_key is missing while auth_jwt_public_key exists (mismatched JWT pair): restore the matching private key, or rerun with --force to rotate both halves";
        }
    }
}

fn should_generate(name, force) {
    if force || !secrets::has(name) {
        log("[ok] queued generated secret `" + name + "`");
        true
    } else {
        log("[info] secret `" + name + "` already exists");
        false
    }
}

// Both halves come from one call whenever either is generated: on `--force`,
// or when both are missing. When both already exist and `--force` is absent,
// neither is touched.
if force || (!has_private && !has_public) {
    let jwt = random::jwt_env_keys();
    generated["auth_jwt_private_key"] = jwt["private_key"];
    generated["auth_jwt_public_key"] = jwt["public_key"];
    log("[ok] queued generated secret `auth_jwt_private_key`");
    log("[ok] queued generated secret `auth_jwt_public_key`");
} else {
    log("[info] secret `auth_jwt_private_key` already exists");
    log("[info] secret `auth_jwt_public_key` already exists");
}
if should_generate("auth_oauth_secret_key", force) {
    generated["auth_oauth_secret_key"] = random::base64(32);
}
if should_generate("encryption_key", force) {
    generated["encryption_key"] = random::base64(32);
}
if should_generate("aws_access_key_id", force) {
    generated["aws_access_key_id"] = "minioadmin";
}
if should_generate("aws_secret_access_key", force) {
    generated["aws_secret_access_key"] = "minioadmin";
}
if should_generate("ai_router_api_key", force) {
    generated["ai_router_api_key"] = "local-dev-key";
}

if generated.len() > 0 {
    secrets::set_many(generated);
    log("[ok] stored " + generated.len().to_string() + " generated secret(s)");
}

// A consumer's extra generator runs as its own task, after the keys above are
// stored, so it can see them. The task receives this script's arguments, so a
// forced rotation also rotates consumer keys. It is a no-op unless
// `secrets.generate_extra` names a script.
task::run("secrets:generate-extra", args);

log("[ok] local dev secret generation complete");
