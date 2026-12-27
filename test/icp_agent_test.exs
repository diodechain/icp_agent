defmodule ICPAgentTest do
  alias DiodeClient.Wallet
  use ExUnit.Case
  doctest ICPAgent

  test "greets the world" do
    {decoded, ""} =
      <<68, 73, 68, 76, 1, 107, 2, 156, 194, 1, 127, 229, 142, 180, 2, 113, 1, 0, 0>>
      |> Candid.decode_parameters()

    ^decoded = [{Candid.namehash("ok"), nil}]

    {[{0, 1}], ""} =
      <<68, 73, 68, 76, 1, 108, 2, 0, 121, 1, 121, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0>>
      |> Candid.decode_parameters()

    wallet =
      ICPAgent.wallet_from_pem("""
      -----BEGIN EC PRIVATE KEY-----
      MHQCAQEEIGfKHuyoCCCbEXb0789MIdWiCIpZo1LaKApv95SSIaWPoAcGBSuBBAAK
      oUQDQgAEahC99Avid7r8D6kIeLjjxJ8kwdJRy5nPrN9o18P7xHT95i0JPr5ivc9v
      CB8vG2s97NB0re2MhqvdWgradJZ8Ow==
      -----END EC PRIVATE KEY-----
      """)

    reftext = "42gbo-uiwfn-oq452-ql6yp-4jsqn-a6bxk-n7l4z-ni7os-yptq6-3htob-vqe"
    refbin = ICPAgent.decode_textual(reftext)

    idsize = byte_size(ICPAgent.wallet_id(wallet))
    ^idsize = byte_size(refbin)
    ^refbin = ICPAgent.wallet_id(wallet)
    ^reftext = ICPAgent.wallet_textual(wallet)
    IO.puts("wallet textual: #{reftext}")

    "0xdb8e57abc8cda1525d45fdd2637af091bc1f28b35819a40df71517d1501f2c76" =
      ICPAgent.h(1_685_570_400_000_000_000) |> DiodeClient.Base16.encode()

    "0x6c0b2ae49718f6995c02ac5700c9c789d7b7862a0d53e6d40a73f1fcd2f70189" =
      ICPAgent.h("DIDL\x00\xFD*") |> DiodeClient.Base16.encode()

    "0x1d1091364d6bb8a6c16b203ee75467d59ead468f523eb058880ae8ec80e2b101" =
      ICPAgent.hash_of_map(%{
        "request_type" => "call",
        "sender" => <<0x04>>,
        "ingress_expiry" => 1_685_570_400_000_000_000,
        "canister_id" => "\x00\x00\x00\x00\x00\x00\x04\xD2",
        "method_name" => "hello",
        "arg" => "DIDL\x00\xFD*"
      })
      |> DiodeClient.Base16.encode()
  end

  test "call" do
    w =
      Wallet.from_privkey(
        DiodeClient.Base16.decode(
          "0xb6dbce9418872c4b8f5a10a5778e247c60cdb0265f222c0bfdbe565cfe63d64a"
        )
      )

    IO.puts("wallet_textual: #{ICPAgent.wallet_textual(w)}")
    IO.puts("wallet_address: #{Wallet.printable(w)}")

    canister_id = "tnqzy-zaaaa-aaaao-qkeza-cai"

    [{0, 1}] = ICPAgent.call(canister_id, w, "test_record_output", [], [])

    {request_id, _ret} = ICPAgent.raw_call(canister_id, w, "test_record_output", [], [])
    ret = ICPAgent.poll_call(canister_id, w, request_id)
    [{0, 1}] = ret

    [3] =
      ICPAgent.call(
        canister_id,
        w,
        "test_record_input",
        [{:record, [:nat32, :nat32]}],
        [{1, 2}]
      )
  end

  test "status" do
    %{"replica_health_status" => "healthy", "root_key" => root_key} =
      ICPAgent.status()

    IO.puts("root_key: #{inspect(Base.encode16(root_key.value))}")

    assert Base.encode16(root_key.value) ==
             "308182301D060D2B0601040182DC7C0503010201060C2B0601040182DC7C05030201036100814C0E6EC71FAB583B08BD81373C255C3C371B2E84863C98A4F1E08B74235D14FB5D9C0CD546D9685F913A0C0B2CC5341583BF4B4392E467DB96D65B9BB4CB717112F8472E0D5A4D14505FFD7484B01291091C5F87B98883463F98091A0BAAAE"
  end

  test "query sns" do
    # https://internetcomputer.org/docs/current/developer-docs/smart-contracts/advanced-features/system-canisters
    address = "qaa6y-5yaaa-aaaaa-aaafa-cai"
    # https://github.com/dfinity/ic/blob/master/rs/nns/sns-wasm/canister/sns-wasm.did
    method = "get_latest_sns_version_pretty"
    [version] = ICPAgent.query(address, Wallet.new(), method)
    IO.puts("version: #{inspect(version)}")
  end

  test "pem" do
    w = Wallet.new()
    assert ICPAgent.wallet_from_pem(ICPAgent.wallet_private_pem(w)) == w
  end

  describe "time provider" do
    defmodule StubClock do
      def now(:nanosecond), do: 1_766_625_231_000_000_000
    end

    setup do
      on_exit(fn -> Application.delete_env(:icp_agent, :time_provider) end)
      :ok
    end

    test "current_time_ns/0 falls back to System.os_time(:nanosecond)" do
      Application.delete_env(:icp_agent, :time_provider)
      before_ns = System.os_time(:nanosecond)
      now_ns = ICPAgent.current_time_ns()
      after_ns = System.os_time(:nanosecond)

      assert now_ns >= before_ns and now_ns <= after_ns
    end

    test "current_time_ns/0 uses 1-arity function provider" do
      expected = 1_700_000_000_000_000_000
      Application.put_env(:icp_agent, :time_provider, fn :nanosecond -> expected end)

      assert ICPAgent.current_time_ns() == expected
    end

    test "current_time_ns/0 uses {module, function} tuple provider" do
      Application.put_env(:icp_agent, :time_provider, {StubClock, :now})

      assert ICPAgent.current_time_ns() == 1_766_625_231_000_000_000
    end
  end

  describe "parse_http_date/1" do
    test "parses RFC 1123 binary and single-element list headers" do
      assert ICPAgent.parse_http_date("Fri, 25 Dec 2026 01:08:26 GMT") == {:ok, 1_798_160_906}
      assert ICPAgent.parse_http_date(["Fri, 25 Dec 2026 01:08:26 GMT"]) == {:ok, 1_798_160_906}
    end

    test "returns :error for invalid inputs" do
      assert ICPAgent.parse_http_date(nil) == :error
      assert ICPAgent.parse_http_date([]) == :error
      assert ICPAgent.parse_http_date("not a date") == :error
      assert ICPAgent.parse_http_date("Fri, 99 Dec 2026 01:08:26 GMT") == :error
      assert ICPAgent.parse_http_date("Fri, 25 Foo 2026 01:08:26 GMT") == :error
    end
  end

  describe "expiry_error?/1 and parse_expiry_error/1" do
    @sample_error "Invalid request expiry: Specified ingress_expiry not within expected range: Minimum allowed expiry: 2026-12-25 00:54:54.935654645 UTC, Maximum allowed expiry: 2026-12-25 01:00:24.935654645 UTC, Provided expiry:        2026-12-25 08:57:23.168 UTC"

    test "detects expiry errors and ignores unrelated errors" do
      assert ICPAgent.expiry_error?(@sample_error)
      refute ICPAgent.expiry_error?("timeout")
      refute ICPAgent.expiry_error?(%Req.TransportError{reason: :nxdomain})
      refute ICPAgent.expiry_error?(nil)
    end

    test "extracts minimum allowed expiry UTC unix seconds" do
      assert ICPAgent.parse_expiry_error(@sample_error) == {:ok, 1_798_160_094}
      assert ICPAgent.parse_expiry_error("Invalid request expiry: no timestamp") == :error
      assert ICPAgent.parse_expiry_error(:other) == :error
    end
  end

  test "ICPAgent.status/0 reuses Req.Finch without invoking Req.FinchSupervisor" do
    Application.ensure_all_started(:req)

    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, packet: :http_bin, active: false, reuseaddr: true])

    {:ok, port} = :inet.port(listen)
    body = CBOR.encode(%CBOR.Tag{tag: 55_799, value: %{"replica_health_status" => "healthy"}})

    server =
      spawn_link(fn ->
        resp =
          "HTTP/1.1 200 OK\r\ncontent-type: application/cbor\r\ncontent-length: #{byte_size(body)}\r\nconnection: close\r\n\r\n#{body}"

        drain_headers = fn drain, sock ->
          case :gen_tcp.recv(sock, 0, 1_000) do
            {:ok, :http_eoh} -> :ok
            {:ok, _} -> drain.(drain, sock)
            _ -> :ok
          end
        end

        for _ <- 1..15 do
          with {:ok, sock} <- :gen_tcp.accept(listen) do
            drain_headers.(drain_headers, sock)
            _ = :gen_tcp.send(sock, resp)
            :gen_tcp.close(sock)
          end
        end
      end)

    prev_domain = System.get_env("ICP_DOMAIN")
    System.put_env("ICP_DOMAIN", "http://127.0.0.1:#{port}")

    try do
      sup = Process.whereis(Req.FinchSupervisor)
      children_before = DynamicSupervisor.which_children(sup) |> length()

      assert %{"replica_health_status" => "healthy"} = ICPAgent.status()
      {:reductions, r0} = Process.info(sup, :reductions)

      for _ <- 1..10 do
        assert %{"replica_health_status" => "healthy"} = ICPAgent.status()
      end

      {:reductions, r1} = Process.info(sup, :reductions)
      children_after = DynamicSupervisor.which_children(sup) |> length()

      assert r1 - r0 == 0
      assert children_after == children_before
    after
      if prev_domain == nil,
        do: System.delete_env("ICP_DOMAIN"),
        else: System.put_env("ICP_DOMAIN", prev_domain)

      Process.unlink(server)
      Process.exit(server, :kill)
      :gen_tcp.close(listen)
    end
  end

  test "server_time/0 returns UTC unix timestamp from boundary node" do
    assert {:ok, unix_s} = ICPAgent.server_time()
    assert is_integer(unix_s) and unix_s > 1_700_000_000
  end

  for host <- ICPAgent.boundary_hosts() do
    test "boundary host #{host} responds to /api/v2/status" do
      System.put_env("ICP_DOMAIN", unquote(host))

      try do
        assert %{"replica_health_status" => "healthy", "root_key" => root_key} =
                 ICPAgent.status()

        assert %CBOR.Tag{tag: :bytes, value: key} = root_key
        # The DFX root key is 134 bytes; if we got one back the host is serving
        # the real ICP API rather than some placeholder or error page.
        assert is_binary(key) and byte_size(key) > 0
      after
        System.delete_env("ICP_DOMAIN")
      end
    end
  end
end
