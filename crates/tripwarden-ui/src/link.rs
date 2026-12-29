//! The connection to the service, on a thread of its own: neither the window nor the icon ever
//! waits for it. The thread sleeps in one wait that ends with news, an answer, something to do
//! or the time it was asked to wake at, so at rest it costs nothing.
use crate::driver::Mailbox;
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};
use tripwarden_protocol::{FrameError, Request};
use tripwarden_view::{Failed, Input, Lost};
use tripwarden_win::pipe::{Client, ClientError, Heard, PIPE_NAME, Wake};

/// How long an answer may take. The service answers these requests at once, unless it is busy
/// with something long.
const ANSWER: Duration = Duration::from_secs(120);
/// For the service to take a request, which it does even while it prepares an answer.
const SENDING: Duration = Duration::from_secs(10);

/// Who to talk to.
#[derive(Clone, Debug)]
pub struct Service {
    name: String,
    /// `None` for the system and the administrators.
    owner: Option<String>,
}

impl Service {
    /// The one that was installed. The program knows no other.
    pub fn installed() -> Self {
        Self {
            name: PIPE_NAME.into(),
            owner: None,
        }
    }

    /// A pretended one, for tests and examples: the pipe belongs to the SID `owner`.
    pub fn pretended(name: &str, owner: &str) -> Self {
        Self {
            name: name.into(),
            owner: Some(owner.into()),
        }
    }

    pub(crate) fn connect(&self) -> Result<Client, ClientError> {
        match &self.owner {
            None => Client::connect(&self.name),
            Some(owner) => Client::connect_expecting(&self.name, owner),
        }
    }
}

enum Order {
    Connect,
    Send { ticket: u64, request: Request },
    WakeAt(Instant),
    End,
}

/// What the thread is told to do. Dropping it ends the thread.
pub(crate) struct Link {
    orders: Arc<Mutex<Vec<Order>>>,
    wake: Wake,
}

impl Link {
    /// Everything that happens arrives in `letters`.
    pub(crate) fn start(service: Service, letters: Mailbox<Input>) -> io::Result<Self> {
        let link = Self {
            orders: Arc::default(),
            wake: Wake::new()?,
        };
        let worker = Worker {
            service,
            letters,
            orders: Arc::clone(&link.orders),
            wake: link.wake.clone(),
            client: None,
            asked: HashMap::new(),
            wake_at: None,
        };
        thread::Builder::new()
            .name("connection".into())
            .spawn(move || worker.run())?;
        Ok(link)
    }

    pub(crate) fn connect(&self) {
        self.order(Order::Connect);
    }

    pub(crate) fn send(&self, ticket: u64, request: Request) {
        self.order(Order::Send { ticket, request });
    }

    /// Takes the place of the time given before.
    pub(crate) fn wake_at(&self, at: Instant) {
        self.order(Order::WakeAt(at));
    }

    fn order(&self, order: Order) {
        let mut orders = self.orders.lock().unwrap_or_else(PoisonError::into_inner);
        orders.push(order);
        drop(orders);
        self.wake.wake();
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        // Nobody waits for the thread: it may be looking for the service.
        self.order(Order::End);
    }
}

struct Worker {
    service: Service,
    letters: Mailbox<Input>,
    orders: Arc<Mutex<Vec<Order>>>,
    wake: Wake,
    client: Option<Client>,
    /// The tickets that wait for an answer on this connection, by the number of the call, and
    /// until when.
    asked: HashMap<u64, (u64, Instant)>,
    wake_at: Option<Instant>,
}

impl Worker {
    fn run(mut self) {
        loop {
            let orders = {
                let mut orders = self.orders.lock().unwrap_or_else(PoisonError::into_inner);
                std::mem::take(&mut *orders)
            };
            for order in orders {
                match order {
                    Order::Connect => self.connect(),
                    Order::Send { ticket, request } => self.send(ticket, request),
                    Order::WakeAt(at) => self.wake_at = Some(at),
                    Order::End => return,
                }
            }
            if !self.wait() {
                return;
            }
            self.look_at_the_time(Instant::now());
        }
    }

    fn connect(&mut self) {
        // What was asked on the connection before is over, and its answers go with it.
        self.asked.clear();
        self.client = None;
        self.letters.send(match self.service.connect() {
            Ok(client) => {
                self.client = Some(client);
                Input::Connected
            }
            Err(error) => Input::Lost(why_not_connected(&error)),
        });
    }

    fn send(&mut self, ticket: u64, request: Request) {
        // Without a connection its end was already told, and that answers for this too.
        let Some(client) = &mut self.client else {
            return;
        };
        match client.send(request, SENDING) {
            Ok(call) => {
                let by = Instant::now() + ANSWER;
                self.asked.insert(call, (ticket, by));
            }
            Err(ClientError::Frame(FrameError::TooLarge)) => self.answer(ticket, Failed::NoAnswer),
            Err(error) => self.lose(&error),
        }
    }

    /// The only place where the thread sleeps. Returns false when it cannot.
    fn wait(&mut self) -> bool {
        let answers = self.asked.values().map(|(_, by)| *by);
        let until = answers.chain(self.wake_at).min();
        let Some(client) = &mut self.client else {
            return self.wake.wait(until).is_ok();
        };
        match client.hear(&self.wake, until) {
            Ok(Heard::News(news)) => self.letters.send(Input::News(news)),
            Ok(Heard::Reply { id, response }) => {
                // One that came too late has been given up.
                if let Some((ticket, _)) = self.asked.remove(&id) {
                    let answer = Ok(response);
                    self.letters.send(Input::Answer { ticket, answer });
                }
            }
            Ok(Heard::Woken | Heard::Late) => {}
            Err(error) => self.lose(&error),
        }
        true
    }

    fn look_at_the_time(&mut self, now: Instant) {
        let late: Vec<u64> = self
            .asked
            .extract_if(|_, (_, by)| *by <= now)
            .map(|(_, (ticket, _))| ticket)
            .collect();
        for ticket in late {
            self.answer(ticket, Failed::NoAnswer);
        }
        if self.wake_at.is_some_and(|at| at <= now) {
            self.wake_at = None;
            self.letters.send(Input::Woken);
        }
    }

    fn answer(&self, ticket: u64, failed: Failed) {
        let answer = Err(failed);
        self.letters.send(Input::Answer { ticket, answer });
    }

    fn lose(&mut self, error: &ClientError) {
        self.client = None;
        self.asked.clear();
        self.letters.send(Input::Lost(match error {
            ClientError::Frame(FrameError::Version { .. }) => Lost::OtherVersion,
            _ => Lost::Dropped,
        }));
    }
}

/// Why the service was not reached.
fn why_not_connected(error: &ClientError) -> Lost {
    match error {
        ClientError::Io(error) if error.kind() == io::ErrorKind::NotFound => Lost::Stopped,
        // Every user of this PC may open the pipe of the service: one that refuses, or that
        // belongs to somebody else, is not its own.
        ClientError::Io(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            Lost::NameTaken
        }
        ClientError::NotTheService => Lost::NameTaken,
        // The greeting is the first thing that another version may write differently.
        ClientError::Frame(_) => Lost::OtherVersion,
        // It is there, but it has no room or is about to stop.
        ClientError::Io(_)
        | ClientError::TimedOut
        | ClientError::Closed
        | ClientError::Closing(_) => Lost::Dropped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripwarden_protocol::ClosingReason;

    #[test]
    fn every_failure_to_connect_has_its_reason() {
        let io = |code| ClientError::Io(io::Error::from_raw_os_error(code));
        for (error, why) in [
            // No such file, access denied, and something else.
            (io(2), Lost::Stopped),
            (io(5), Lost::NameTaken),
            (io(1450), Lost::Dropped),
            (ClientError::NotTheService, Lost::NameTaken),
            (
                ClientError::Frame(FrameError::Version { ours: 1, theirs: 2 }),
                Lost::OtherVersion,
            ),
            (ClientError::Frame(FrameError::Invalid), Lost::OtherVersion),
            (ClientError::TimedOut, Lost::Dropped),
            (ClientError::Closed, Lost::Dropped),
            (
                ClientError::Closing(ClosingReason::TooManyConnections),
                Lost::Dropped,
            ),
        ] {
            assert_eq!(why_not_connected(&error), why, "{error:?}");
        }
    }
}
