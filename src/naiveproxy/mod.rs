#[cfg(test)]
mod client_compat_tests;
mod h2_multi_stream;
mod naive_client_handler;
mod naive_client_session;
mod naive_hyper_service;
#[cfg(test)]
pub(crate) use naive_hyper_service::contract_server;
mod naive_padding_stream;
mod naive_server_handler;
#[cfg(test)]
mod route_tests;
mod user_lookup;

pub use naive_client_handler::NaiveProxyTcpClientHandler;
pub use naive_server_handler::setup_naive_server_stream;
pub use user_lookup::UserLookup;
