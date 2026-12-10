fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(feature = "cli-api")]
    generate_local_service();
}

#[cfg(feature = "cli-api")]
fn generate_local_service() {
    use tonic_build::manual::{Builder, Method, Service};

    fn service(name: &str, methods: &[(&str, &str, &str, &str, bool)]) -> Service {
        let mut service = Service::builder().name(name).package("daemon");
        for &(name, route, request, response, stream) in methods {
            let method = Method::builder()
                .name(name)
                .route_name(route)
                .input_type(format!("crate::control_api::message::{request}"))
                .output_type(format!("crate::control_api::message::{response}"))
                .codec_path("tonic_prost::ProstCodec");
            let method = if stream {
                method.server_streaming()
            } else {
                method
            };
            service = service.method(method.build());
        }
        service.build()
    }

    Builder::new().build_client(false).compile(&[
        service(
            "StartedService",
            &[
                (
                    "select_outbound",
                    "SelectOutbound",
                    "Selection",
                    "Empty",
                    false,
                ),
                (
                    "subscribe_groups",
                    "SubscribeGroups",
                    "Empty",
                    "Groups",
                    true,
                ),
                (
                    "get_clash_mode_status",
                    "GetClashModeStatus",
                    "Empty",
                    "Modes",
                    false,
                ),
                (
                    "set_clash_mode",
                    "SetClashMode",
                    "ModeRequest",
                    "Empty",
                    false,
                ),
                (
                    "close_all_connections",
                    "CloseAllConnections",
                    "Empty",
                    "Empty",
                    false,
                ),
            ],
        ),
        service(
            "DNSLookup",
            &[("lookup_ipv4", "LookupIPv4", "Lookup", "Addresses", false)],
        ),
        service(
            "RuntimeConfig",
            &[
                ("apply", "Apply", "ApplyConfig", "Empty", false),
                ("status", "Status", "Empty", "Revision", false),
            ],
        ),
        service(
            "RouteTraffic",
            &[("subscribe", "Subscribe", "Empty", "Totals", true)],
        ),
    ]);
}
