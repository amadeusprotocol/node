defmodule FabricGen do
  use GenServer

  def isSyncing() do
    case :persistent_term.get(FabricSyncing, nil) do
      nil -> false
      atomic -> :atomics.get(atomic, 1) == 1
    end
  end

  def exitAfterMySlot() do
    :persistent_term.put(:exit_after_my_slot, true)
  end

  def snapshotBeforeMySlot() do
    :persistent_term.put(:snapshot_before_my_slot, true)
  end

  def start_link() do
    GenServer.start_link(__MODULE__, %{}, name: __MODULE__)
  end

  def init(state) do
    :persistent_term.put(FabricSyncing, :atomics.new(1, []))
    :erlang.send_after(2000, self(), :tick)
    {:ok, %{next_restart: :os.system_time(1000) + 3*60*60_000}}
  end

  def handle_info(:tick, state) do
    state = if true do tick(state) else state end
    :erlang.send_after(20, self(), :tick)

    if :os.system_time(1000) > state.next_restart do
      {:stop, :shutdown, state}
    else
      {:noreply, state}
    end
  end

  def tick(state) do
    :persistent_term.get(FabricSyncing) |> :atomics.put(1, 1)

    proc_consensus()
    proc_entries()
    proc_consensus()
    maybe_produce_state_bundle()
    tick_slot(state)

    :persistent_term.get(FabricSyncing) |> :atomics.put(1, 0)
    state
  end

  # Attempts a state-peer-download bundle inline (synchronously). One of
  # these three trigger windows must be open for an attempt to fire; each
  # attempt is then gated inside produce_bundle_inline on the rtx-consistent
  # check temporal_tip == rooted_tip, so a bundle only lands when the chain
  # is quiescent enough that contractstate matches the rooted anchor:
  #
  #   * BOOTSTRAP     — no bundle anywhere yet (every tick retries until one
  #                     lands).
  #   * VALIDATOR     — we hold a key in the current epoch's validator set
  #                     and the rooted_tip was signed by one of our keys.
  #   * NON-VALIDATOR — rooted is past offset @bundle_target_offset into the
  #                     current epoch (every tick retries inside the window).
  #
  # Only one bundle per epoch is produced — already_have_bundle_for_epoch?
  # short-circuits subsequent ticks once a bundle for this epoch is on disk.
  defp maybe_produce_state_bundle() do
    if Application.fetch_env!(:ama, :statepeerdownload) do
      rooted = DB.Chain.rooted_height() || 0
      cond do
        rooted == 0 -> :ok
        already_have_bundle_for_epoch?(rooted) -> :ok
        true ->
          latest = :persistent_term.get(FabricSnapshot.bundle_latest_key(), nil)
          cond do
            # Bootstrap: no bundle anywhere.
            is_nil(latest) -> produce_bundle_inline(rooted)
            # Validator: produce bundle right after block
            in_current_validator_set?(rooted) and my_key_signed_rooted_tip?() -> produce_bundle_inline(rooted)
            # Non-validator fallback: rem(rooted, 100_000) == 1000.
            FabricSnapshot.is_bundle_target?(rooted) -> produce_bundle_inline(rooted)
            true -> :ok
          end
      end
    end
  end

  defp already_have_bundle_for_epoch?(rooted) do
    case :persistent_term.get(FabricSnapshot.bundle_latest_key(), nil) do
      %{height: h} -> div(h, 100_000) == div(rooted, 100_000)
      _ -> false
    end
  end

  defp in_current_validator_set?(height) do
    validators = DB.Chain.validators_for_height(height) || []
    my_pks = Application.fetch_env!(:ama, :keys_all_pks) || []
    !!Enum.any?(my_pks, &(&1 in validators))
  end

  defp my_key_signed_rooted_tip?() do
    case DB.Chain.rooted_tip_entry() do
      %{header: %{signer: signer}} ->
        signer in (Application.fetch_env!(:ama, :keys_all_pks) || [])
      _ -> false
    end
  end

  defp produce_bundle_inline(_height) do
    %{db: db, cf: cf} = :persistent_term.get({:rocksdb, Fabric})
    case RDB.transaction_with_snapshot(db) do
      {:ok, rtx} ->
        r = RocksDB.get("rooted_tip",   %{rtx: rtx, cf: cf.sysconf})
        t = RocksDB.get("temporal_tip", %{rtx: rtx, cf: cf.sysconf})
        cond do
          !is_binary(r) or !is_binary(t) ->
            RDB.transaction_rollback(rtx)
          r != t ->
            RDB.transaction_rollback(rtx)
          true ->
            case RDB.transaction_get_cf(rtx, cf.entry, r) do
              {:ok, entry_blob} when is_binary(entry_blob) ->
                entry = Entry.unpack_from_db(entry_blob)
                height = entry.header.height
                FabricSnapshot.write_statepeerdownload_bundle(rtx, height)
                IO.inspect {:bundle_produced_at, height}
              _ ->
                RDB.transaction_rollback(rtx)
            end
        end
      err ->
        IO.inspect {:bundle_snapshot_open_failed, err}
        :error
    end
  end

  def tick_slot(state) do
    #IO.inspect "tick_slot"
    sleep = Application.fetch_env!(:ama, :testnet_sleep)
    if sleep > 0 do Process.sleep(sleep) end

    if proc_if_my_slot() do
      proc_entries()
      proc_consensus()
      #proc_compact()
      if :persistent_term.get(:exit_after_my_slot, nil) do
        :erlang.halt()
      end
    end

    state
  end

  def proc_compact() do
    %{db: db, cf: cf} = :persistent_term.get({:rocksdb, Fabric})
    ts_m = :os.system_time(1000)
    #:ok = :rocksdb.sync_wal(db)
    RocksDB.flush_all(db, cf)
    RocksDB.compact_all(db, cf)
    took = :os.system_time(1000) - ts_m
    if took > 1000 do
      IO.puts "compact_took #{took}"
    end
  end

  def best_entry_for_height(height) do
    parent_hash = DB.Entry.by_height_in_main_chain(height - 1)
    next_entries = height
    |> DB.Entry.by_height()
    |> Enum.filter(& &1.header.prev_hash == parent_hash)
    |> Enum.map(fn(entry)->
        {claim_hash, score} = DB.Attestation.best_consensus_by_entryhash(entry.hash)
        {entry, claim_hash, score}
    end)
    |> Enum.filter(fn {_entry, claim_hash, _score} -> claim_hash end)
    |> Enum.sort_by(fn {entry, _claim_hash, score} -> {-score, entry.header.slot, !entry[:mask], entry.hash} end)
  end

  def proc_consensus() do
    entry_root = DB.Chain.rooted_tip_entry()
    entry_temp = DB.Chain.tip_entry()
    height_root = entry_root.header.height
    height_temp = entry_temp.header.height
    if height_root < height_temp do
      proc_consensus_1(height_root+1)
      if DB.Chain.rooted_tip() != entry_root.hash do
        #  event_consensus
        #  NodeGen.broadcast_tip()
      end
    end
  end

  defp proc_consensus_1(next_height) do
    FabricInbox.drain_consensus(next_height, DB.Entry.by_height_in_main_chain(next_height - 1))
    next_entries = best_entry_for_height(next_height)
    #IO.inspect {next_entries, next_height}
    case List.first(next_entries) do
        {best_entry, claim_hash, _score} ->
          if DB.Attestation.quorum?(best_entry.hash, claim_hash) do
            my_claim_hash = DB.Entry.claim_hash(best_entry.hash)
            in_chain = DB.Entry.in_chain(best_entry.hash)
            cond do
              #We did not apply the entry due to doubleblock or slash block
              #Switch chain to it
              !in_chain ->
                rewind_to_hash = DB.Entry.by_height_in_main_chain(best_entry.header.height - 1)
                IO.puts "softfork: rewind to entry #{Base58.encode(rewind_to_hash)}, height #{best_entry.header.height - 1}"
                true = DB.Chain.rewind(rewind_to_hash)
                proc_consensus()

              claim_hash != my_claim_hash ->
                height = best_entry.header.height
                slot = best_entry.header.slot
                rewind_to_hash = DB.Entry.by_height_in_main_chain(best_entry.header.height - 1)
                IO.puts "EMERGENCY: consensus chose entry #{Base58.encode(best_entry.hash)} for height/slot #{height}/#{slot}"
                IO.puts "but our claim is #{Base58.encode(my_claim_hash)} while consensus is #{Base58.encode(claim_hash)}"
                IO.puts "EMERGENCY: consensus halted as state is out of sync with network"
                true = DB.Chain.rewind(rewind_to_hash)
                :erlang.halt()

              true ->
                Application.fetch_env!(:ama, :rpc_events) && FabricEventGen.event_rooted(best_entry, claim_hash)
                %{db: db, cf: cf} = :persistent_term.get({:rocksdb, Fabric})
                RocksDB.put("rooted_tip", best_entry.hash, %{db: db, cf: cf.sysconf})
                FabricInbox.drop_rooted(best_entry.header.height)
                proc_consensus()
            end
          end
        _ -> nil
    end
  end

  #a slash entry the set signed with a quorum (masked) replaces an unrooted,
  #unmasked sibling at the same height: a block released once the motion is
  #under way must not void it. rewind onto the rooted parent; proc_entries
  #then applies the masked entry (it sorts first). once per masked entry, and
  #the sibling is stored again: if the masked entry does not apply on the
  #parent, the sibling comes back and stays
  def prefer_quorum_sibling() do
    rooted = DB.Chain.rooted_tip_entry()
    height = rooted.header.height + 1
    with applied when is_binary(applied) <- DB.Entry.by_height_in_main_chain(height),
         %{} = applied_entry <- DB.Entry.by_hash(applied),
         false <- !!applied_entry[:mask],
         set = DB.Chain.validator_set_for_height(height),
         %{} = masked <- Enum.find(DB.Entry.by_height(height), fn(e)->
           e.hash != applied and e.header.prev_hash == rooted.hash and e.header.prev_slot == rooted.header.slot
             and !!e[:mask] and BLS12AggSig.quorum?(e, set)
         end),
         false <- :persistent_term.get({FabricGen, :preferred_sibling}, nil) == masked.hash do
      :persistent_term.put({FabricGen, :preferred_sibling}, masked.hash)
      IO.puts "🔁 quorum slash entry #{Base58.encode(masked.hash)} replaces unrooted #{Base58.encode(applied)} at #{height}"
      DB.Chain.rewind(rooted.hash) && DB.Entry.insert(applied_entry)
    end
  end

  def proc_entries() do
    softfork_hash = :persistent_term.get(SoftforkHash, [])
    softfork_deny_hash = :persistent_term.get(SoftforkDenyHash, [])

    prefer_quorum_sibling()
    cur_entry = DB.Chain.tip_entry()
    cur_slot = cur_entry.header.slot
    height = cur_entry.header.height
    next_height = height + 1
    FabricInbox.drain_entries(next_height, cur_entry.hash)
    next_entries = next_height
    |> DB.Entry.by_height()
    |> Enum.filter(fn(next_entry)->
      #in slot
      next_slot = next_entry.header.slot
      validator_for_entry = DB.Chain.validator_for_height(Entry.height(next_entry))
      in_slot = cond do
        next_entry.header.signer == validator_for_entry -> true
        !!next_entry[:mask] ->
            set = DB.Chain.validator_set_for_height(Entry.height(next_entry))
            next_entry.header.signer in ValidatorSet.active(set) and BLS12AggSig.quorum?(next_entry, set)

        true -> false
      end

      #is incremental slot
      slot_delta = next_slot - cur_slot

      cond do
        !in_slot -> false
        slot_delta != 1 -> false
        next_entry.hash in softfork_deny_hash -> false
        #arrival-time checks used whatever validator set we had then; a slash in
        #the parent can change it, so re-check against the state we apply on
        Entry.validate_next(cur_entry, next_entry) != %{error: :ok} -> false
        true -> true
      end
    end)
    |> Enum.sort_by(& {&1.hash not in softfork_hash, &1.header.slot, !&1[:mask], &1.hash})

    case List.first(next_entries) do
      nil -> nil
      entry ->
        start_ts = :os.system_time(1000)
        task = Task.async(fn -> FabricGen.apply_entry(entry) end)
        %{error: :ok, claim_hash: claim_hash, receipts: r, muts: m} = Task.await(task, :infinity)

        Application.fetch_env!(:ama, :rpc_events) && FabricEventGen.event_applied(entry, claim_hash, m, r)
        TXPool.delete_packed(entry.txs)

        proc_entries()
    end
  end

  #attesting is normally single-shot inside apply_entry_1, gated on replica
  #leadership at the moment of apply. an entry applied inside a leadership hole
  #(boot window after a restart, ack flap, failover) is skipped there and
  #nothing ever re-attests it: the slot is filled so it cannot be re-produced,
  #and catchup can only serve attestations that already exist somewhere. the
  #chain then wedges with the unattested entry as the temporal tip (production
  #needs rooted == height, so nothing builds past it). once the group elects a
  #leader again it re-attests the tip for any pack key still missing from it
  @retro_attest_grace_ms 8_000   #let the apply-path attestation land + propagate first
  def maybe_retro_attest(entry) do
    cond do
      :persistent_term.get({ReplicaGen, :config}, nil) == nil -> nil
      entry.header.height <= (DB.Chain.rooted_height() || 0) -> nil
      !ReplicaGen.can_sign?() -> nil
      true ->
        try do retro_attest_tip(entry, :os.system_time(1000))
        catch e,r -> IO.inspect {FabricGen, :retro_attest_failed, e, r} end
    end
  end

  defp retro_attest_tip(entry, now) do
    height = entry.header.height
    hash = entry.hash
    claim = DB.Entry.claim(hash)
    seen = DB.Entry.seentime(hash)
    cond do
      !claim -> nil
      !seen or now - seen < @retro_attest_grace_ms -> nil
      true ->
        set = DB.Chain.validator_set_for_height(height)
        validators = ValidatorSet.active(set)
        seeds = Application.fetch_env!(:ama, :keys)
        |> Enum.filter(& &1.pk in validators)
        |> Enum.filter(fn(seed)->
          #never sign twice at one height, and skip once our signature is
          #already visible in an aggregate (followers never store the leader's
          #raw attestation, only the consensus carries its mask bit)
          !DB.Attestation.by_height_by_signer(height, seed.pk)
            and !signer_in_consensus?(hash, Claim.hash(claim), set, seed.pk)
        end)
        #the group's choice, only once there is something to sign
        seeds = cond do
          seeds == [] -> []
          ReplicaGen.choose(height, hash) -> seeds
          true ->
            warn_once({:retro_attest_refused, height, hash}, "🔁 ⚠️  group holds another value at #{height}, not attesting #{Base58.encode(hash)}")
            []
        end
        attestations = Enum.map(seeds, fn(seed)->
          attestation = Attestation.sign(seed.seed, claim)
          DB.Attestation.put(attestation, height)
          FabricInbox.aggregate_attestation(attestation)
          attestation
        end)
        if attestations != [] do
          IO.puts "🩹 retro-attested tip #{height} entry #{Base58.encode(hash)}"
          msg = NodeProto.event_attestation(attestations)
          NodeGen.broadcast(msg)
          peers = Application.fetch_env!(:ama, :seedanrs_as_peers)
          send(NodeGen.get_socket_gen(), {:send_to, peers, msg})
        end
    end
  end

  defp warn_once(key, msg) do
    if :persistent_term.get({FabricGen, :last_warn}, nil) != key do
      :persistent_term.put({FabricGen, :last_warn}, key)
      IO.puts msg
    end
  end

  defp signer_in_consensus?(entry_hash, claim_hash, set, pk) do
    case DB.Attestation.consensus(entry_hash, claim_hash) do
      %{aggsig: aggsig} ->
        case BLS12AggSig.validate(aggsig, set) do
          {:ok, signers} -> pk in signers
          _ -> false
        end
      _ -> false
    end
  end

  def proc_if_my_slot() do
    entry = DB.Chain.tip_entry()
    next_slot = entry.header.slot + 1
    next_height = entry.header.height + 1
    next_validator = DB.Chain.validator_for_height(next_height)

    am_i_next = Enum.find(Application.fetch_env!(:ama, :keys), & &1.pk == next_validator)

    rooted_tip = DB.Chain.rooted_tip()

    set_next = DB.Chain.validator_set_for_height(next_height)
    slotFilled = DB.Entry.by_height(next_height)
    |> Enum.any?(fn(e)->
      cond do
        #a stored fork at this height (other parent) must not inhibit production
        e.header.prev_hash != entry.hash -> false
        e.header.signer == next_validator -> true
        !!e[:mask] -> BLS12AggSig.quorum?(e, set_next)
        true -> false
      end
    end)

    #before considering production: if the unrooted tip is missing our pack
    #signatures (applied inside a replica leadership hole), re-attest it
    maybe_retro_attest(entry)

    cond do
      slotFilled -> nil

      !FabricSyncAttestGen.isQuorumSynced() -> nil

      #replica follower: never produce
      !!am_i_next and !ReplicaGen.can_sign?() -> nil

      am_i_next ->
        if :persistent_term.get(:snapshot_before_my_slot, nil) do
          :persistent_term.erase(:snapshot_before_my_slot)
          IO.inspect "taking snapshot #{DB.Chain.rooted_height()}"
          FabricSnapshot.snapshot_tmp()
        end

        !Application.fetch_env!(:ama, :testnet) && IO.puts("🔧 im in slot #{next_slot}, working.. *Click Clak*")

        produce_insert_and_broadcast_next_entry(am_i_next.seed, entry)

      true ->
        nil
    end
  end

  def produce_insert_and_broadcast_next_entry(seed, cur_entry) do
    with %{} = unsigned <- production_candidate(seed, cur_entry),
         height = unsigned.header.height,
         hash = Entry.header_hash(unsigned.header),
         #the group chooses the entry (with the candidate itself) before it is
         #signed: a leader cut off inside its ack lease would otherwise sign a
         #height its successor signs again
         true <- ReplicaGen.choose(height, hash, %{entry: unsigned, kind: :produce}) do
      next_entry = Entry.sign(seed, unsigned)
      insert_and_broadcast_produced(next_entry)
    else
      _ -> nil
    end
  end

  defp insert_and_broadcast_produced(next_entry) do
    DB.Entry.insert(next_entry)

    msg = NodeProto.event_entry(Entry.pack_for_net(next_entry))
    NodeGen.broadcast(msg)

    #Ensure RPC nodes are as up-to-date as possible
    #TODO: fix this in a better way later
    peers = Application.fetch_env!(:ama, :seedanrs_as_peers)
    send(NodeGen.get_socket_gen(), {:send_to, peers, msg})
    send(NodeGen, :signal_tips_change)

    next_entry
  end

  #the unsigned entry we may propose (ReplicaGen.bound/1). the header commits
  #to the txs, so a rebuild hashes differently:
  #  * the group already holds a production value at this height (ours from
  #    before a timeout or crash, or one a replica that died left behind,
  #    pushed to us with its promise): that one, always, if it sits on our tip
  #  * anything else is bound there, the height is closed, or we are not a
  #    prepared leader: nothing can be produced, build nothing
  #  * free: the one stored for this parent, else a fresh build, stored by
  #    hash before it is proposed
  defp production_candidate(seed, cur_entry) do
    pk = BlsEx.get_public_key!(seed)
    height = cur_entry.header.height + 1
    case ReplicaGen.bound(height) do
      %{hash: hash, kind: :produce} ->
        case ReplicaGen.get_candidate(hash) do
          %{entry: %{header: %{signer: ^pk, prev_hash: prev}} = e} when prev == cur_entry.hash -> e
          _ -> nil
        end
      :free ->
        stored = case MnesiaKV.get(ReplicaKV, "produce_candidate") do
          %{hash: hash} -> ReplicaGen.get_candidate(hash)
          _ -> nil
        end
        case stored do
          %{entry: %{header: %{prev_hash: prev, signer: ^pk}} = e} when prev == cur_entry.hash -> e
          _ ->
            e = build_next_entry(seed, cur_entry)
            hash = ReplicaGen.put_candidate(e, :produce)
            MnesiaKV.merge_override(ReplicaKV, "produce_candidate", %{hash: hash})
            e
        end
      _ -> nil
    end
  end

  defp build_next_entry(seed, cur_entry) do
    next_height = cur_entry.header.height + 1
    txs = TXPool.grab_next_valid(next_height, Entry.entry_max_txs_bytes())
    Entry.build_next(seed, cur_entry, txs)
  end

  def make_mapenv(next_entry) do
      %{
          :readonly => false,
          :seed => nil,
          :seedf64 => 1.0,
          :entry_signer => next_entry.header.signer,
          :entry_prev_hash => next_entry.header.prev_hash,
          :entry_slot => next_entry.header.slot,
          :entry_prev_slot => next_entry.header.prev_slot,
          :entry_height => next_entry.header.height,
          :entry_epoch => div(next_entry.header.height, 100_000),
          :entry_vr => next_entry.header.vr,
          :entry_vr_b3 => Blake3.hash(next_entry.header.vr),
          :entry_dr => next_entry.header.dr,
          :tx_index => 0,
          :tx_signer => nil, #env.txu.tx.signer,
          :tx_nonce => nil, #env.txu.tx.nonce,
          :tx_hash => nil, #env.txu.hash,
          :account_origin => nil, #env.txu.tx.signer,
          :account_caller => nil, #env.txu.tx.signer,
          :account_current => nil, #action.contract,
          :attachments => "",
          :call_counter => 0,
          :call_exec_points => 10_000_000,
          :call_exec_points_remaining => 10_000_000,
      }
  end

  def apply_entry(next_entry) do
      %{db: db, cf: cf} = :persistent_term.get({:rocksdb, Fabric})
      height = DB.Chain.height()
      if !height or (height + 1) == Entry.height(next_entry) do
          apply_entry_1(next_entry)
      else
          %{error: :invalid_height}
      end
  end
  def apply_entry_1(next_entry) do
      %{db: db} = :persistent_term.get({:rocksdb, Fabric})

      start_contract_exec = :os.system_time(1000)

      entry = next_entry
      {rtx, receipts, root_receipts, root_contractstate} = RDB.apply_entry(db, entry.hash,
        Application.fetch_env!(:ama, :trainer_pk), Application.fetch_env!(:ama, :trainer_sk),
        !!Application.fetch_env!(:ama, :testnet), !!Application.fetch_env!(:ama, :archival_node),
        !!Application.fetch_env!(:ama, :rpc_events)
      )

      took_contract_exec = :os.system_time(1000) - start_contract_exec
      if took_contract_exec > 100 do
        IO.puts "Contract Exec took #{took_contract_exec}ms #{next_entry.header.height}"
      end

      #receipts != [] && IO.inspect receipts
      #IO.inspect {entry.header.height, :erlang.crc32(root_receipts), :erlang.crc32(root_contractstate)}
      #IO.inspect Enum.map(m, & Map.put(&1, :key, RocksDB.ascii_dump(&1.key))), limit: 11111111111

      #call the exit
      #mapenv = make_mapenv(next_entry)
      #{m_exit, m_exit_rev} = BIC.Base.call_exit(mapenv)
      #m = m ++ m_exit
      #m_rev = m_rev ++ m_exit_rev

      height = Entry.height(next_entry)
      claim = Claim.build(height, next_entry.hash, root_contractstate, root_receipts)

      DB.Entry.apply_mmr(next_entry, root_receipts, root_contractstate, %{rtx: rtx})

      set = DB.Chain.validator_set_for_height(height, %{rtx: rtx})
      validators = ValidatorSet.active(set)
      #replica followers never attest: the leader attests for the shared keys.
      #never attest a different entry at a height already signed (a softfork
      #sibling, or a successor leader re-applying a height): the group must
      #choose this entry at this height first
      my_validators = if !ReplicaGen.can_sign?() do [] else
        Application.fetch_env!(:ama, :keys) |> Enum.filter(& &1.pk in validators)
      end
      my_validators = if my_validators != [] and ReplicaGen.choose(height, next_entry.hash) do my_validators else [] end
      attestations = Enum.map(my_validators, fn(seed)->
        attestation = Attestation.sign(seed.seed, claim)
        DB.Attestation.put(attestation, height, %{rtx: rtx})
        attestation
      end)
      if length(attestations) > 0 do
        DB.Attestation.set_consensus(Map.put(claim, :aggsig, BLS12AggSig.aggregate(set, attestations)), %{rtx: rtx})

        if FabricSyncAttestGen.isQuorumSyncedOffByX(6) do
          msg = NodeProto.event_attestation(attestations)
          NodeGen.broadcast(msg)
          #Ensure RPC nodes are as up-to-date as possible
          #TODO: fix this in a better way later
          peers = Application.fetch_env!(:ama, :seedanrs_as_peers)
          send(NodeGen.get_socket_gen(), {:send_to, peers, msg})
        end
      end

      :ok = RocksDB.transaction_commit(rtx)
      DB.Entry.store_validator_record_proof(next_entry)
      FabricSnapshot.maybe_dump_fork_contractstate(height, next_entry.hash)

      %{error: :ok, claim_hash: Claim.hash(claim), muts: nil, receipts: receipts}
  end
end
