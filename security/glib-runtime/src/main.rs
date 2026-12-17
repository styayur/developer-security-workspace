use glib::prelude::*;
use std::hint::black_box;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for _ in 0..1000 {
        let values = ["first", "", "中文", "last"];
        let variant = black_box(values.to_variant());
        assert!(variant.array_iter_str()?.eq(values));
        assert!(variant.array_iter_str()?.rev().eq(values.into_iter().rev()));
        let mut mixed = variant.array_iter_str()?;
        assert_eq!(mixed.next(), Some("first"));
        assert_eq!(mixed.next_back(), Some("last"));
        assert_eq!(mixed.nth(1), Some("中文"));
        assert_eq!(mixed.next_back(), None);
        assert_eq!(variant.array_iter_str()?.nth_back(1), Some("中文"));
        assert_eq!(variant.array_iter_str()?.nth(usize::MAX), None);
        assert_eq!(
            Vec::<String>::new().to_variant().array_iter_str()?.next(),
            None
        );
    }
    Ok(())
}
