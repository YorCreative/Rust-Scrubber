use std::io::{Read as _, stdin};

use laravel::console::{Console, command};
use laravel::container::Inject;
use scrubber::{Scrubber, all_passed};

/// Check every scrubber pattern against its own sample.
#[command("scrubber:validate")]
pub(crate) async fn validate(scrubber: Inject<Scrubber>, console: &mut Console) -> u8 {
    let rows = scrubber.validate();
    if rows.is_empty() {
        console.error("No patterns or secrets selected.");
        return 1;
    }
    console.table(
        ["Pattern", "Status", "Message"],
        rows.iter().map(|row| {
            [
                row.label.clone(),
                format!("{:?}", row.status),
                row.message.clone(),
            ]
        }),
    );

    if all_passed(&rows) {
        console.success(format!("{} patterns and secrets passed.", rows.len()));
        0
    } else {
        console.error("Some patterns failed. Give each one a sample that it matches.");
        1
    }
}

/// Preview a text from stdin or a prompt after scrubbing. Text that no pattern
/// recognizes stays visible.
#[command("scrubber:test")]
pub(crate) async fn test(scrubber: Inject<Scrubber>, console: &mut Console) -> laravel::Result<()> {
    let text = if console.is_interactive() {
        console.password("Which text?").await?
    } else {
        let input = laravel::task::spawn_blocking(|| {
            let mut input = Vec::new();
            stdin().read_to_end(&mut input).map(|_| input)
        });
        String::from_utf8_lossy(&input.await??).into_owned()
    };

    let result = scrubber.test(&text);
    console.line(result.scrubbed.trim_end_matches('\n'));
    for (pattern, count) in &result.patterns {
        console.info(format!("{pattern}: {count}"));
    }
    Ok(())
}
