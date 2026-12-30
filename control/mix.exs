defmodule Mesh.MixProject do
  use Mix.Project

  def project do
    [
      app: :session_mesh,
      version: "0.1.0",
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      escript: [main_module: Mesh.CLI.Escript, name: "mesh", app: nil],
      # The root Dockerfile bundles ERTS. By default the target must supply the same OTP.
      releases: [
        session_mesh: [
          include_executables_for: [:unix],
          include_erts: System.get_env("MIX_INCLUDE_ERTS") == "true"
        ]
      ],
      elixirc_paths: ["lib", generated()],
      test_ignore_filters: [&String.starts_with?(&1, "test/support/")],
      aliases: [compile: [&generate/1, "compile"]]
    ]
  end

  def application, do: [extra_applications: [:logger, :crypto, :public_key, :ssl], mod: {Mesh.Application, []}]

  defp deps do
    [
      # Mesh.StreamProxy uses internal structs and messages of Bandit, so test
      # each minor version before a change here.
      {:bandit, "~> 1.16.0"},
      {:plug, "~> 1.21"},
      {:jason, "~> 1.4"},
      {:protobuf, "~> 0.17.1"},
      {:grpc, "~> 1.0.3"},
      {:mint, "~> 1.12"},
      {:finch, "~> 0.23.0"},
      {:jose, "~> 1.11"},
      {:yaml_elixir, "~> 2.13"}
    ]
  end

  defp generated, do: "_build/#{Mix.env()}/mesh_proto"

  defp generate(_) do
    Mix.Task.run("loadpaths")
    sources = Path.wildcard("../proto/mesh/v1/*.proto")
    output = generated()
    targets = Path.wildcard(Path.join(output, "**/*.pb.ex"))

    if length(targets) != length(sources) or Mix.Utils.stale?(sources ++ ["mix.exs"], targets) do
      File.mkdir_p!(output)
      plugin = Path.join(output, "protoc-gen-elixir")

      File.write!(plugin, """
      #!/bin/sh
      exec elixir -pa "$PROTOBUF_EBIN" -e 'Application.load(:protobuf); Protobuf.Protoc.CLI.main([])'
      """)

      File.chmod!(plugin, 0o755)

      args = [
        "-I../proto",
        "--plugin=protoc-gen-elixir=#{plugin}",
        "--elixir_out=plugins=grpc:#{output}" | sources
      ]

      env = [{"PROTOBUF_EBIN", Path.join(Mix.Project.build_path(), "lib/protobuf/ebin")}]

      case System.cmd("protoc", args, env: env, stderr_to_stdout: true) do
        {_, 0} -> :ok
        {error, _} -> Mix.raise(error)
      end
    end
  end
end
