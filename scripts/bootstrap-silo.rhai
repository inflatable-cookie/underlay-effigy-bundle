fn optional_config_string(path, fallback) {
    let value = config::get(path);
    if value.type_of() == "()" {
        return fallback;
    }
    if value.type_of() != "string" {
        throw `expected Effigy config string at ${path}, got ${value.type_of()}`;
    }
    return str::trim(value);
}

fn bundle_host() {
    let host = optional_config_string("bundle.host", "");
    if host == "" {
        throw "underlay silo bootstrap helper requires `[bundle].host`";
    }
    return host;
}

fn project_name() {
    let name = optional_config_string("bundle.project_name", "");
    if name == "" {
        throw "underlay silo bootstrap helper requires `[bundle].project_name`";
    }
    return name;
}

fn route_domain(host, path, fallback_label) {
    let label = optional_config_string(path, fallback_label);
    if label == "" {
        return host;
    }
    return label + "." + host;
}

fn blob_bucket_name() {
    let project = project_name();
    let base = if str::ends_with(project, "-dev") {
        str::replace(project, "-dev", "")
    } else {
        project
    };
    return base + "-media";
}

fn running_container() {
    let args = ["python3", env("EFFIGY_PROFILE_HELPER"), "select", env("EFFIGY_PROFILE_STACK")];
    if env("EFFIGY_PROFILE_HYBRID") == "true" { args.push("--hybrid"); }
    let result = exec::run(args, #{ run_in: "host" });
    require_success(result, "failed to select a running profile");
    let name = str::trim(result["stdout"].to_string());
    log_warn(`profile: using ${name}`);
    return name;
}

fn required_config_string(path) {
    let value = config::get(path);
    if value.type_of() == "()" {
        throw `missing required Effigy config value: ${path}`;
    }
    return value.to_string();
}

fn require_success(result, message) {
    if !result["success"] {
        throw `${message}\n${result["stderr"]}`;
    }
}

let host = bundle_host();
let front_domain = route_domain(host, "bundle.routes.front", "");
let admin_domain = route_domain(host, "bundle.routes.admin", "admin");
let bucket = blob_bucket_name();
let container_name = running_container();

// Silo's mc accepts S3 XML CORS configuration only.
let cors_xml = "<CORSConfiguration><CORSRule><AllowedOrigin>https://"
    + front_domain
    + "</AllowedOrigin><AllowedOrigin>https://"
    + admin_domain
    + "</AllowedOrigin><AllowedMethod>GET</AllowedMethod><AllowedMethod>HEAD</AllowedMethod><AllowedMethod>PUT</AllowedMethod><AllowedHeader>*</AllowedHeader><ExposeHeader>ETag</ExposeHeader><ExposeHeader>x-amz-request-id</ExposeHeader><ExposeHeader>x-amz-id-2</ExposeHeader><MaxAgeSeconds>3000</MaxAgeSeconds></CORSRule></CORSConfiguration>";

let shell_script = "set -eu\n"
    + "mc alias set local http://127.0.0.1:9000 minioadmin minioadmin >/dev/null 2>&1\n"
    + "until mc ready local >/dev/null 2>&1; do sleep 1; done\n"
    + "mc mb local/" + bucket + " --ignore-existing >/dev/null\n"
    + "mc anonymous set download local/" + bucket + " >/dev/null\n"
    + "cat > /tmp/effigy-silo-cors.xml <<'EOF'\n"
    + cors_xml
    + "\nEOF\n"
    + "mc cors set local/" + bucket + " /tmp/effigy-silo-cors.xml >/dev/null\n";

let result = exec::run(
    ["sh", "-lc", shell_script],
    #{ run_in: "container", container: container_name, service: "silo", cwd: "/" },
);

require_success(result, "failed to configure silo bucket and cors");
log(`[ok] configured silo bucket ${bucket} with public-read and browser upload cors`);
