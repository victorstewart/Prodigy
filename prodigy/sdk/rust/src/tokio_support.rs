// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

use std::future::Future;
use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream as StdUnixStream;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};

use crate::{ContainerParameters, ControlPolicy, Dispatch, FrameDecoder, NeuronHub, ResourceDeltaReasonCode};

const READ_BUFFER_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NeuronEvent
{
   Shutdown,
   Closed,
}

#[derive(Debug)]
pub enum ReactorEvent<E>
{
   Neuron(NeuronEvent),
   App(E),
}

pub struct ReactorSink<E>
{
   tx: mpsc::UnboundedSender<io::Result<ReactorEvent<E>>>,
}

impl<E> Clone for ReactorSink<E>
{
   fn clone(&self) -> Self
   {
      Self {
         tx: self.tx.clone(),
      }
   }
}

pub struct TokioReactor<E>
{
   tx: mpsc::UnboundedSender<io::Result<ReactorEvent<E>>>,
   rx: mpsc::UnboundedReceiver<io::Result<ReactorEvent<E>>>,
}

enum Command
{
   Ready,
   RuntimeReady,
   Resize(ResizeAnswer, oneshot::Sender<io::Result<ContainerParameters>>),
}

enum ResizeAnswer
{
   Adopt(u64, u16, u32, u32, u32),
   Defer(u64, String, ResourceDeltaReasonCode),
   Reject(u64, String, ResourceDeltaReasonCode),
}

pub struct TokioNeuron<D: Dispatch>
{
   hub: NeuronHub<D>,
   reader: tokio::net::unix::OwnedReadHalf,
   writer: tokio::net::unix::OwnedWriteHalf,
}

pub struct TokioNeuronHandle
{
   parameters: ContainerParameters,
   command_tx: mpsc::Sender<Command>,
   ready_sent: bool,
   runtime_ready_sent: bool,
}

impl<E> ReactorSink<E>
{
   pub fn app(&self, event: E) -> io::Result<()>
   {
      self.send(Ok(ReactorEvent::App(event)))
   }

   fn neuron(&self, event: NeuronEvent) -> io::Result<()>
   {
      self.send(Ok(ReactorEvent::Neuron(event)))
   }

   fn error(&self, error: io::Error) -> io::Result<()>
   {
      self.send(Err(error))
   }

   fn send(&self, event: io::Result<ReactorEvent<E>>) -> io::Result<()>
   {
      self.tx
         .send(event)
         .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "reactor closed"))
   }
}

impl<E> TokioReactor<E>
{
   pub fn new() -> Self
   {
      let (tx, rx) = mpsc::unbounded_channel();
      Self { tx, rx }
   }

   pub fn sink(&self) -> ReactorSink<E>
   {
      ReactorSink {
         tx: self.tx.clone(),
      }
   }

   pub async fn next(&mut self) -> Option<io::Result<ReactorEvent<E>>>
   {
      self.rx.recv().await
   }
}

impl<E> Default for TokioReactor<E>
{
   fn default() -> Self
   {
      Self::new()
   }
}

impl<E> TokioReactor<E>
where
   E: Send + 'static,
{
   pub fn once<F, T>(&self, event: E, future: F)
   where
      F: Future<Output = io::Result<T>> + Send + 'static,
      T: Send + 'static,
   {
      let sink = self.sink();
      tokio::spawn(async move {
         match future.await
         {
            Ok(_) =>
            {
               let _ = sink.app(event);
            }
            Err(error) =>
            {
               let _ = sink.error(error);
            }
         }
      });
   }

   pub fn attach_neuron<D>(&self, neuron: TokioNeuron<D>) -> TokioNeuronHandle
   where
      D: Dispatch + Send + 'static,
   {
      neuron.attach(self.sink())
   }
}

impl<D: Dispatch> TokioNeuron<D>
{
   pub fn new(parameters: ContainerParameters, dispatch: D) -> io::Result<Self>
   {
      let std_neuron = unsafe { StdUnixStream::from_raw_fd(parameters.neuron_fd) };
      std_neuron.set_nonblocking(true)?;
      let (reader, writer) = UnixStream::from_std(std_neuron)?.into_split();
      Ok(Self {
         hub: NeuronHub::new_borrowed_transport(parameters, dispatch)?,
         reader,
         writer,
      })
   }

   pub fn from_process(dispatch: D) -> io::Result<Self>
   {
      Self::new(ContainerParameters::from_process()?, dispatch)
   }

   pub fn with_control_policy(mut self, control_policy: ControlPolicy) -> Self
   {
      self.hub = self.hub.with_control_policy(control_policy);
      self
   }

   /// Declare resize adoption on the hub; see `NeuronHub::declare_resize_adoption`.
   pub fn with_resize_adoption(mut self, timeout_seconds: u16) -> io::Result<Self>
   {
      self.hub.declare_resize_adoption(timeout_seconds)?;
      Ok(self)
   }

   pub fn with_credentials_refresh_ack(mut self) -> Self
   {
      self.hub = self.hub.with_credentials_refresh_ack();
      self
   }

   pub fn with_auto_acks(self) -> Self
   {
      self.with_credentials_refresh_ack()
   }

   pub fn parameters(&self) -> &ContainerParameters
   {
      &self.hub.parameters
   }
}

impl<D> TokioNeuron<D>
where
   D: Dispatch + Send + 'static,
{
   fn attach<E>(self, sink: ReactorSink<E>) -> TokioNeuronHandle
   where
      E: Send + 'static,
   {
      Self::attach_io(self.hub, self.reader, self.writer, sink)
   }

   fn attach_io<E>(
      hub: NeuronHub<D>,
      reader: impl AsyncRead + Unpin + Send + 'static,
      writer: impl AsyncWrite + Unpin + Send + 'static,
      sink: ReactorSink<E>,
   ) -> TokioNeuronHandle
   where
      E: Send + 'static,
   {
      let parameters = hub.parameters.clone();
      let (command_tx, command_rx) = mpsc::channel(4);
      tokio::spawn(async move {
         if let Err(error) = Self::run(hub, reader, writer, command_rx, sink.clone()).await
         {
            let _ = sink.error(error);
         }
      });
      TokioNeuronHandle {
         parameters,
         command_tx,
         ready_sent: false,
         runtime_ready_sent: false,
      }
   }

   async fn run<E>(
      mut hub: NeuronHub<D>,
      mut reader: impl AsyncRead + Unpin,
      mut writer: impl AsyncWrite + Unpin,
      mut command_rx: mpsc::Receiver<Command>,
      sink: ReactorSink<E>,
   ) -> io::Result<()>
   where
      E: Send + 'static,
   {
      let mut decoder = FrameDecoder::default();
      let mut read_buffer = [0; READ_BUFFER_BYTES];
      let mut commands_open = true;
      loop
      {
         tokio::select!
         {
            maybe_command = command_rx.recv(), if commands_open =>
            {
               let completion = match maybe_command
               {
                  Some(Command::Ready) =>
                  {
                     hub.queue_ready()?;
                     None
                  }
                  Some(Command::RuntimeReady) =>
                  {
                     hub.queue_runtime_ready();
                     None
                  }
                  Some(Command::Resize(answer, done)) =>
                  {
                     let result = match answer
                     {
                        ResizeAnswer::Adopt(id, cores, millis, memory, storage) =>
                           hub.adopt_resource_delta(id, cores, millis, memory, storage),
                        ResizeAnswer::Defer(id, reason, code) => hub.defer_resource_delta(id, &reason, code),
                        ResizeAnswer::Reject(id, reason, code) => hub.reject_resource_delta(id, &reason, code),
                     };
                     // A stale delta ID concerns this caller only.
                     if let Err(error) = result
                     {
                        let _ = done.send(Err(error));
                        continue;
                     }
                     Some(done)
                  }
                  None =>
                  {
                     commands_open = false;
                     continue;
                  }
               };
               write_frames(&mut writer, hub.drain_outbound_bytes()?).await?;
               if let Some(done) = completion
               {
                  let _ = done.send(Ok(hub.parameters.clone()));
               }
            }
            // Select only on the cancellation-safe read. Once a frame has
            // been consumed, a command must not interrupt a partial write.
            read = reader.read(&mut read_buffer) =>
            {
               let count = read?;
               if count == 0
               {
                  let _ = sink.neuron(NeuronEvent::Closed);
                  return Ok(());
               }

               write_frames(&mut writer, hub.handle_bytes(&mut decoder, &read_buffer[..count])?).await?;
               if hub.shutdown_requested()
               {
                  let _ = sink.neuron(NeuronEvent::Shutdown);
                  return Ok(());
               }
            }
         }
      }
   }
}

impl TokioNeuronHandle
{
   pub fn parameters(&self) -> &ContainerParameters
   {
      &self.parameters
   }

   async fn resize(&mut self, answer: ResizeAnswer) -> io::Result<()>
   {
      let closed = || io::Error::new(io::ErrorKind::BrokenPipe, "neuron reactor closed");
      let (done, result) = oneshot::channel();
      self.command_tx.send(Command::Resize(answer, done)).await.map_err(|_| closed())?;
      self.parameters = result.await.map_err(|_| closed())??;
      Ok(())
   }

   /// Complete a resize after dispatch returns. Success means the reactor
   /// has written the answer, even when the Neuron sends no further frames.
   pub async fn adopt_resource_delta(
      &mut self, delta_id: u64, logical_cores: u16, cpu_millis: u32, memory_mb: u32, storage_mb: u32,
   ) -> io::Result<()>
   {
      self.resize(ResizeAnswer::Adopt(delta_id, logical_cores, cpu_millis, memory_mb, storage_mb)).await
   }

   pub async fn defer_resource_delta(
      &mut self, delta_id: u64, reason: &str, code: ResourceDeltaReasonCode,
   ) -> io::Result<()>
   {
      self.resize(ResizeAnswer::Defer(delta_id, reason.to_owned(), code)).await
   }

   pub async fn reject_resource_delta(
      &mut self, delta_id: u64, reason: &str, code: ResourceDeltaReasonCode,
   ) -> io::Result<()>
   {
      self.resize(ResizeAnswer::Reject(delta_id, reason.to_owned(), code)).await
   }

   pub async fn ready(&mut self) -> io::Result<()>
   {
      if self.ready_sent
      {
         return Ok(());
      }

      self.command_tx
         .send(Command::Ready)
         .await
         .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "neuron reactor closed"))?;
      self.ready_sent = true;
      Ok(())
   }

   pub async fn runtime_ready(&mut self) -> io::Result<()>
   {
      if self.runtime_ready_sent
      {
         return Ok(());
      }

      self.command_tx
         .send(Command::RuntimeReady)
         .await
         .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "neuron reactor closed"))?;
      self.runtime_ready_sent = true;
      Ok(())
   }
}

async fn write_frames(
   writer: &mut (impl AsyncWrite + Unpin),
   frames: Vec<Vec<u8>>,
) -> io::Result<()>
{
   for frame in frames
   {
      writer.write_all(&frame).await?;
   }

   Ok(())
}

#[cfg(test)]
mod tests
{
   use std::os::fd::IntoRawFd;
   use std::os::unix::net::UnixStream as StdUnixStream;

   use crate::{build_message_frame, build_ready_frame, build_runtime_ready_frame, DefaultDispatch, ResizeAdoptionDeclaration};

   use super::*;

   #[derive(Clone, Copy, Debug, Eq, PartialEq)]
   enum AppEvent
   {
      ProbeReady,
   }

   #[tokio::test(flavor = "current_thread")]
   async fn late_resize_answers_flush_without_more_neuron_traffic()
   {
      use crate::{ResourceDelta, ResourceDeltaReasonCode};
      use tokio::time::{timeout, Duration};

      struct Defer;
      impl Dispatch for Defer
      {
         fn begin_shutdown(&mut self, _: &mut NeuronHub<Self>) {}
         fn resource_delta(&mut self, hub: &mut NeuronHub<Self>, delta: ResourceDelta)
         {
            hub.defer_resource_delta(delta.delta_id, "workers quiescing", ResourceDeltaReasonCode::Unspecified).unwrap();
         }
      }

      let request = include_bytes!("../../fixtures/frame.resource_delta.request_dedicated.bin");
      let deferred = include_bytes!("../../fixtures/frame.resource_delta.deferred.bin");
      let adopted = include_bytes!("../../fixtures/frame.resource_delta.adopted.bin");
      let rejected = include_bytes!("../../fixtures/frame.resource_delta.rejected_below_allocated.bin");
      let hub = NeuronHub::new_without_transport(ContainerParameters::default(), Defer).unwrap()
         .with_resize_adoption(45).unwrap();
      let (transport, mut peer) = tokio::io::duplex(rejected.len());
      let (reader, writer) = tokio::io::split(transport);
      let reactor = TokioReactor::<()>::new();
      let mut handle = TokioNeuron::attach_io(hub, reader, writer, reactor.sink());

      timeout(Duration::from_secs(2), async {
         peer.write_all(request).await.unwrap();
         // The two replies exceed the buffer. Sending a readiness command
         // while the second write is blocked must preserve both frames.
         peer.write_all(request).await.unwrap();
         tokio::task::yield_now().await;
         handle.runtime_ready().await.unwrap();
         tokio::task::yield_now().await;
         let mut bytes = vec![0; deferred.len()];
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, deferred);
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, deferred);

         let ready = build_runtime_ready_frame().unwrap();
         bytes.resize(ready.len(), 0);
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, ready);

         // A stale completion must not terminate the reactor or emit a frame.
         assert_eq!(handle.adopt_resource_delta(40, 5, 5000, 2048, 8192).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData);
         handle.adopt_resource_delta(41, 5, 5000, 2048, 8192).await.unwrap();
         assert_eq!(handle.parameters().logical_cores, 5);
         bytes.resize(adopted.len(), 0);
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, adopted);

         // A retry gets the latest answer, without dispatching again.
         peer.write_all(request).await.unwrap();
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, adopted);
         handle.defer_resource_delta(41, "workers quiescing", ResourceDeltaReasonCode::Unspecified).await.unwrap();
         bytes.resize(deferred.len(), 0);
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, deferred);
         handle.reject_resource_delta(41, "storage below allocated", ResourceDeltaReasonCode::BelowAllocated).await.unwrap();
         bytes.resize(rejected.len(), 0);
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, rejected);
      }).await.expect("late resize answer was not flushed");
   }

   #[tokio::test(flavor = "current_thread")]
   async fn reactor_receives_app_and_neuron_events()
   {
      let (container_end, neuron_end) = StdUnixStream::pair().unwrap();
      neuron_end.set_nonblocking(true).unwrap();

      let parameters = ContainerParameters {
         neuron_fd: container_end.into_raw_fd(),
         ..ContainerParameters::default()
      };

      let mut reactor = TokioReactor::new();
      let mut neuron = reactor.attach_neuron(TokioNeuron::new(parameters, DefaultDispatch).unwrap());
      let mut neuron_stream = UnixStream::from_std(neuron_end).unwrap();

      reactor.once(AppEvent::ProbeReady, async { Ok::<_, io::Error>(()) });

      match reactor.next().await.unwrap().unwrap()
      {
         ReactorEvent::App(AppEvent::ProbeReady) =>
         {
            neuron.ready().await.unwrap();
         }
         event => panic!("unexpected reactor event: {event:?}"),
      }

      let ready = build_ready_frame(&ResizeAdoptionDeclaration::default()).unwrap();
      let mut bytes = vec![0u8; ready.len()];
      neuron_stream.read_exact(&mut bytes).await.unwrap();
      assert_eq!(bytes, ready);

      neuron.runtime_ready().await.unwrap();
      neuron.runtime_ready().await.unwrap();
      let runtime_ready = build_runtime_ready_frame().unwrap();
      let mut bytes = vec![0u8; runtime_ready.len()];
      neuron_stream.read_exact(&mut bytes).await.unwrap();
      assert_eq!(bytes, runtime_ready);

      neuron_stream
         .write_all(&build_message_frame(crate::ContainerTopic::Stop, &[]).unwrap())
         .await
         .unwrap();

      match reactor.next().await.unwrap().unwrap()
      {
         ReactorEvent::Neuron(NeuronEvent::Shutdown) =>
         {
         }
         event => panic!("unexpected reactor event: {event:?}"),
      }
   }
}
