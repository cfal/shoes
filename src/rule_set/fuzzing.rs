use std::io;

use super::{mrs, srs};
use crate::fuzzing::RULE_SET_MEMORY;
use crate::rules::{Compiler, Expression};

/// The compilation budget documented for one configuration.
const DOCUMENTED_BUDGET: usize = 512 * 1024 * 1024;

pub(crate) fn srs(file: &[u8]) {
    check(file, srs::decode);
}

pub(crate) fn mrs(file: &[u8]) {
    check(file, |bytes, budget| mrs::decode(bytes, None, budget));
}

fn check(file: &[u8], decode: impl Fn(&[u8], &mut Compiler) -> io::Result<Expression>) {
    // Charging most of the budget up front brings the limit within reach of small inputs.
    let compiler = || {
        let mut compiler = Compiler::default();
        compiler
            .charge(DOCUMENTED_BUDGET - RULE_SET_MEMORY, 0)
            .unwrap();
        compiler
    };
    let mut decoded = false;
    let predicate = compiler().source(|budget| {
        let expression = decode(file, budget)?;
        decoded = true;
        Ok(expression)
    });
    if let Ok(predicate) = predicate {
        for name in [None, Some("exact.example"), Some("a.suffix.example")] {
            for ip in ["192.0.2.1", "2001:db8::1"] {
                predicate.evaluate(name, Some(ip.parse().unwrap()), 443);
            }
        }
    }
    if decoded {
        assert!(decode(&file[..file.len() - 1], &mut compiler()).is_err());
        assert!(decode(&[file, &[0]].concat(), &mut compiler()).is_err());
    }
}
