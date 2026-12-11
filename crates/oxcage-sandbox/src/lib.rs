//! Lightweight process sandbox. No VM, no image: the command runs as a child
//! process wrapped in whatever isolation the host OS offers.
//!
//! | Layer            | Linux                         | macOS                  | Windows                   |
//! |------------------|-------------------------------|------------------------|---------------------------|
//! | Filesystem       | mount ns, read-only binds     | Seatbelt: writes only in workdir | AppContainer (no hosts) or ephemeral workdir |
//! | Network          | net ns (no hosts) / proxy     | Seatbelt: proxy only   | AppContainer (no hosts) or proxy env |
//! | Resources        | RLIMIT_DATA, seccomp denylist | -                      | Job Object memory + procs |
//! | Process tree     | process group kill            | process group kill     | Job Object kill-on-close  |

#[cfg(windows)]
mod appcontainer;
pub mod egress_proxy;
pub mod policy;
pub mod runner;

pub use policy::SandboxSpec;
pub use runner::{RunOutput, StdioMode, run};
